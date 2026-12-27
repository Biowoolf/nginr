use super::*;

#[derive(Clone)]
pub(super) struct BodyDraft {
    pub(super) filters: Vec<crate::config::SubFilter>,
    /// `sub_filter` уже задан на этом уровне: первый локальный очищает
    /// унаследованный список, следующие добавляются к нему (nginx 1.9.4).
    pub(super) filters_local: bool,
    pub(super) once: Option<bool>,
    pub(super) once_local: bool,
    pub(super) last_modified: Option<bool>,
    pub(super) last_modified_local: bool,
    pub(super) types: Option<Vec<String>>,
    pub(super) types_local: bool,
    pub(super) ssi_types: Option<Vec<String>>,
    pub(super) ssi_types_local: bool,
    pub(super) ssi_value_length: Option<usize>,
    pub(super) ssi_value_length_local: bool,
    pub(super) ssi_silent_errors: Option<bool>,
    pub(super) ssi_silent_errors_local: bool,
    pub(super) ssi_last_modified: Option<bool>,
    pub(super) ssi_last_modified_local: bool,
    pub(super) ssi_min_file_chunk: Option<usize>,
    pub(super) ssi_min_file_chunk_local: bool,
    pub(super) addition_types: Option<Vec<String>>,
    pub(super) addition_types_local: bool,
    pub(super) before: Option<String>,
    pub(super) before_local: bool,
    pub(super) after: Option<String>,
    pub(super) after_local: bool,
    pub(super) before_template: Option<vars::Template>,
    pub(super) after_template: Option<vars::Template>,
    /// `charset NAME`; `None` — `off`/не задано. `Some` может быть унаследован.
    pub(super) charset: Option<String>,
    pub(super) charset_local: bool,
    pub(super) source_charset: Option<String>,
    pub(super) source_charset_local: bool,
    pub(super) override_charset: Option<bool>,
    pub(super) override_charset_local: bool,
    pub(super) charset_types: Option<Vec<String>>,
    pub(super) charset_types_local: bool,
    /// Пользовательские таблицы `charset_map` — только http, потом
    /// раскладываются во все server/location после разбора всего http-блока
    /// (nginx не зависит от порядка блоков).
    pub(super) charset_maps: Vec<crate::config::CharsetMap>,
    pub(super) ssi: Option<bool>,
}

pub(super) fn fresh_body() -> BodyDraft {
    BodyDraft {
        filters: Vec::new(),
        filters_local: false,
        once: None,
        once_local: false,
        last_modified: None,
        last_modified_local: false,
        types: None,
        types_local: false,
        ssi_types: None,
        ssi_types_local: false,
        ssi_value_length: None,
        ssi_value_length_local: false,
        ssi_silent_errors: None,
        ssi_silent_errors_local: false,
        ssi_last_modified: None,
        ssi_last_modified_local: false,
        ssi_min_file_chunk: None,
        ssi_min_file_chunk_local: false,
        addition_types: None,
        addition_types_local: false,
        before: None,
        before_local: false,
        after: None,
        after_local: false,
        before_template: None,
        after_template: None,
        charset: None,
        charset_local: false,
        source_charset: None,
        source_charset_local: false,
        override_charset: None,
        override_charset_local: false,
        charset_types: None,
        charset_types_local: false,
        charset_maps: Vec::new(),
        ssi: None,
    }
}

pub(super) fn child_body(parent: &BodyDraft) -> BodyDraft {
    let mut child = parent.clone();
    child.filters_local = false;
    child.once_local = false;
    child.last_modified_local = false;
    child.types_local = false;
    child.ssi_types_local = false;
    child.ssi_value_length_local = false;
    child.ssi_silent_errors_local = false;
    child.ssi_last_modified_local = false;
    child.ssi_min_file_chunk_local = false;
    child.addition_types_local = false;
    child.before_local = false;
    child.after_local = false;
    child.charset_local = false;
    child.source_charset_local = false;
    child.override_charset_local = false;
    child.charset_types_local = false;
    child
}

pub(super) fn finish_body(draft: &BodyDraft) -> BodyEdit {
    let types = with_html(draft.types.clone());
    BodyEdit {
        sub_filters: draft.filters.clone(),
        sub_once: draft.once.unwrap_or(true),
        sub_last_modified: draft.last_modified.unwrap_or(false),
        sub_types: types,
        ssi_types: with_html(draft.ssi_types.clone()),
        ssi_value_length: draft
            .ssi_value_length
            .unwrap_or(crate::config::model::DEFAULT_SSI_VALUE_LENGTH),
        addition_types: with_html(draft.addition_types.clone()),
        before: draft.before.clone(),
        after: draft.after.clone(),
        before_template: draft.before_template.clone(),
        after_template: draft.after_template.clone(),
        ssi_silent_errors: draft.ssi_silent_errors.unwrap_or(false),
        ssi_last_modified: draft.ssi_last_modified.unwrap_or(false),
        ssi_min_file_chunk: draft.ssi_min_file_chunk.unwrap_or(1024),
        charset: draft.charset.clone(),
        charset_utf8: draft
            .charset
            .as_deref()
            .is_some_and(|name| name.eq_ignore_ascii_case("utf-8")),
        source_charset: draft.source_charset.clone(),
        override_charset: draft.override_charset.unwrap_or(false),
        charset_types: draft
            .charset_types
            .clone()
            .unwrap_or_else(crate::reply::charset::default_types),
        charset_maps: draft.charset_maps.clone(),
        ssi: draft.ssi.unwrap_or(false),
        jail: None,
        doc_uri: String::new(),
        ..BodyEdit::default()
    }
}

/// nginx `ngx_http_types_slot` всегда добавляет к локальному списку
/// `text/html` (и наследует его по умолчанию), поэтому фильтр срабатывает
/// для HTML независимо от перечисленных MIME-типов.
pub(super) fn with_html(types: Option<Vec<String>>) -> Vec<String> {
    let mut types = types.unwrap_or_else(|| vec!["text/html".to_string()]);
    if !types
        .iter()
        .any(|item| item.eq_ignore_ascii_case("text/html"))
    {
        types.push("text/html".to_string());
    }
    types
}

pub(super) fn is_body_directive(name: &str) -> bool {
    matches!(
        name,
        "sub_filter"
            | "sub_filter_once"
            | "sub_filter_types"
            | "sub_filter_last_modified"
            | "addition_types"
            | "add_before_body"
            | "add_after_body"
            | "charset"
            | "source_charset"
            | "override_charset"
            | "charset_types"
            | "charset_map"
            | "ssi"
    ) || name.starts_with("ssi_")
}

pub(super) fn apply_body(
    name: &str,
    args: &[String],
    placed: &Placed,
    draft: &mut BodyDraft,
    known: &HashSet<String>,
) -> Result<(), ConfigError> {
    match name {
        "sub_filter" => {
            if args.len() != 2 {
                return Err(placed.invalid("sub_filter: строка и замена"));
            }
            if args[0].is_empty() {
                return Err(placed.invalid("sub_filter: пустая строка"));
            }
            if draft.filters_local && draft.filters.len() == 255 {
                return Err(placed.invalid("sub_filter: не более 255 строк"));
            }
            // nginx приводит аргумент-шаблон к нижнему регистру до компиляции
            // complex value, поэтому имена переменных в шаблоне тоже становятся
            // строчными; раскрытый шаблон фильтр дополнительно привёл к нижнему.
            let search = args[0].to_ascii_lowercase();
            let search =
                vars::parse_template(&search, false, known).map_err(|err| placed.invalid(err))?;
            let replacement =
                vars::parse_template(&args[1], false, known).map_err(|err| placed.invalid(err))?;
            if !draft.filters_local {
                draft.filters.clear();
                draft.filters_local = true;
            }
            draft.filters.push(crate::config::SubFilter {
                search,
                replacement,
            });
        }
        "sub_filter_once" => {
            if draft.once_local {
                return Err(placed.invalid("sub_filter_once повторяется"));
            }
            draft.once = Some(on_off(args, placed, name)?);
            draft.once_local = true;
        }
        "sub_filter_types" => {
            let types = body_types(args, placed, "sub_filter_types")?;
            merge_body_types(&mut draft.types, &mut draft.types_local, types);
        }
        "ssi_types" => {
            let types = body_types(args, placed, "ssi_types")?;
            merge_body_types(&mut draft.ssi_types, &mut draft.ssi_types_local, types);
        }
        "addition_types" => {
            let types = body_types(args, placed, "addition_types")?;
            merge_body_types(
                &mut draft.addition_types,
                &mut draft.addition_types_local,
                types,
            );
        }
        "ssi_value_length" => {
            if draft.ssi_value_length_local {
                return Err(placed.invalid("ssi_value_length повторяется"));
            }
            let text = one_string(args, placed)?;
            let value = parse_ssi_value_length(&text)
                .map_err(|_| placed.invalid(format!("ssi_value_length: не размер ({text})")))?;
            draft.ssi_value_length = Some(value);
            draft.ssi_value_length_local = true;
        }
        "ssi_silent_errors" => {
            if draft.ssi_silent_errors_local {
                return Err(placed.invalid("ssi_silent_errors повторяется"));
            }
            draft.ssi_silent_errors = Some(on_off(args, placed, name)?);
            draft.ssi_silent_errors_local = true;
        }
        "ssi_last_modified" => {
            if draft.ssi_last_modified_local {
                return Err(placed.invalid("ssi_last_modified повторяется"));
            }
            draft.ssi_last_modified = Some(on_off(args, placed, name)?);
            draft.ssi_last_modified_local = true;
        }
        "ssi_min_file_chunk" => {
            if draft.ssi_min_file_chunk_local {
                return Err(placed.invalid("ssi_min_file_chunk повторяется"));
            }
            let [text] = args else {
                return Err(placed.invalid("ssi_min_file_chunk: один размер"));
            };
            let value = parse_size(text)
                .map_err(|_| placed.invalid(format!("ssi_min_file_chunk: не размер ({text})")))?;
            let size = usize::try_from(value)
                .map_err(|_| placed.invalid("ssi_min_file_chunk: слишком большой размер"))?;
            draft.ssi_min_file_chunk = Some(size);
            draft.ssi_min_file_chunk_local = true;
        }
        "sub_filter_last_modified" => {
            if draft.last_modified_local {
                return Err(placed.invalid("sub_filter_last_modified повторяется"));
            }
            draft.last_modified = Some(on_off(args, placed, name)?);
            draft.last_modified_local = true;
        }
        "add_before_body" => {
            set_body_uri_vars(
                &mut draft.before,
                &mut draft.before_template,
                &mut draft.before_local,
                name,
                args,
                placed,
                known,
            )?;
        }
        "add_after_body" => {
            set_body_uri_vars(
                &mut draft.after,
                &mut draft.after_template,
                &mut draft.after_local,
                name,
                args,
                placed,
                known,
            )?;
        }
        "charset" => {
            if draft.charset_local {
                return Err(placed.invalid("charset повторяется"));
            }
            let value = one_string(args, placed)?;
            if value.eq_ignore_ascii_case("off") {
                draft.charset = None;
            } else {
                // Известность имени проверяется после разбора всего http:
                // charset_map может стоять в любом месте http-блока (в том
                // числе после location) и регистрирует имена кодировок.
                draft.charset = Some(value);
            }
            draft.charset_local = true;
        }
        "source_charset" => {
            if draft.source_charset_local {
                return Err(placed.invalid("source_charset повторяется"));
            }
            let value = one_string(args, placed)?;
            if value.eq_ignore_ascii_case("off") {
                return Err(placed
                    .invalid("source_charset: off не поддерживается (не задавайте директиву)"));
            }
            // См. комментарий к charset: имя может быть определено
            // charset_map ниже в http-блоке.
            draft.source_charset = Some(value);
            draft.source_charset_local = true;
        }
        "override_charset" => {
            if draft.override_charset_local {
                return Err(placed.invalid("override_charset повторяется"));
            }
            draft.override_charset = Some(on_off(args, placed, name)?);
            draft.override_charset_local = true;
        }
        "charset_types" => {
            let types = body_types(args, placed, "charset_types")?;
            merge_body_types(
                &mut draft.charset_types,
                &mut draft.charset_types_local,
                types,
            );
        }
        "charset_map" => {
            return Err(placed.invalid("charset_map: нужен блок { from to { ... } }"));
        }
        "ssi" => draft.ssi = Some(on_off(args, placed, name)?),
        name if name.starts_with("ssi_") => {
            return Err(placed.invalid(format!("{name} есть в nginx, у нас пока нет")));
        }
        _ => return Err(placed.invalid(format!("директива {name} не в этом блоке"))),
    }
    Ok(())
}

/// `charset_map from to { hex-src hex-dst ... }` (только http).
pub(super) fn parse_charset_map(
    args: &[String],
    body: &[Stmt],
    placed: &Placed,
    maps: &mut Vec<crate::config::CharsetMap>,
) -> Result<(), ConfigError> {
    let [from, to] = args else {
        return Err(placed.invalid("charset_map: две кодировки"));
    };
    if from.eq_ignore_ascii_case(to) {
        return Err(placed.invalid(format!(
            "charset_map между одной и той же кодировкой \"{from}\""
        )));
    }
    // ngx_http_charset_map_block: пара в любом направлении считается
    // дубликатом (charset indices уже сравниваются без учёта регистра).
    if maps.iter().any(|map| {
        (map.from.eq_ignore_ascii_case(from) && map.to.eq_ignore_ascii_case(to))
            || (map.from.eq_ignore_ascii_case(to) && map.to.eq_ignore_ascii_case(from))
    }) {
        return Err(placed.invalid(format!(
            "charset_map между \"{from}\" и \"{to}\" повторяется"
        )));
    }
    let mut entries = Vec::with_capacity(body.len());
    for stmt in body {
        match stmt {
            Stmt::Dir { name, args, .. } => {
                let entry_placed = place_of(stmt);
                if args.len() != 1 {
                    return Err(
                        entry_placed.invalid("charset_map: запись — два hex-значения (src dst)")
                    );
                }
                entries.push((name.clone(), args[0].clone()));
            }
            other => {
                return Err(place_of(other)
                    .invalid("charset_map: внутри блока допустимы только пары hex-значений"));
            }
        }
    }
    let map = crate::reply::charset::build_map(from, to, &entries)
        .map_err(|message| placed.invalid(message))?;
    maps.push(map);
    Ok(())
}

/// Имя кодировки известно, если его понимает `encoding_rs` либо оно
/// участвует в каком-нибудь `charset_map` (nginx `ngx_http_add_charset`
/// регистрирует имена из charset_map даже без встроенной таблицы).
pub(super) fn charset_name_known(name: &str, maps: &[crate::config::CharsetMap]) -> bool {
    crate::reply::charset::resolve(name).is_some()
        || maps
            .iter()
            .any(|map| map.from.eq_ignore_ascii_case(name) || map.to.eq_ignore_ascii_case(name))
}

/// Проверка имён и пары `charset`/`source_charset` после разбора всего http:
/// в nginx charset_map регистрирует charset по всему http независимо от
/// порядка, а пара без таблицы (и без встроенной перекодировки) — ошибка
/// конфигурации `no "charset_map" between the charsets`.
pub(super) fn validate_charset_body(
    body: &BodyDraft,
    maps: &[crate::config::CharsetMap],
) -> Result<(), ConfigError> {
    if let Some(name) = body.charset.as_deref() {
        if !charset_name_known(name, maps) {
            return Err(ConfigError::Invalid(format!(
                "charset: кодировка не поддерживается ({name})"
            )));
        }
    }
    if let Some(name) = body.source_charset.as_deref() {
        if !charset_name_known(name, maps) {
            return Err(ConfigError::Invalid(format!(
                "source_charset: кодировка не поддерживается ({name})"
            )));
        }
    }
    if let (Some(destination), Some(source)) =
        (body.charset.as_deref(), body.source_charset.as_deref())
    {
        if !source.eq_ignore_ascii_case(destination) {
            let custom = crate::reply::charset::custom_map(maps, source, destination).is_some();
            let builtin = crate::reply::charset::resolve(source).is_some()
                && crate::reply::charset::resolve(destination).is_some();
            if !custom && !builtin {
                return Err(ConfigError::Invalid(format!(
                    "no \"charset_map\" between the charsets \"{source}\" and \"{destination}\""
                )));
            }
        }
    }
    Ok(())
}

/// `ngx_http_types_slot`: первый локальный `*_types` заменяет унаследованный
/// список, следующие на том же уровне дописывают уникальные типы. `*`
/// поглощает весь список и игнорирует всё, что задано после него на уровне.
pub(super) fn merge_body_types(
    slot: &mut Option<Vec<String>>,
    local: &mut bool,
    types: Vec<String>,
) {
    if !*local {
        *slot = Some(types);
        *local = true;
        return;
    }
    let Some(existing) = slot.as_mut() else {
        return;
    };
    if existing.len() == 1 && existing[0] == "*" {
        // nginx после `*` игнорирует остальные аргументы и последующие
        // одноимённые директивы на том же уровне.
    } else if types.len() == 1 && types[0] == "*" {
        *existing = types;
    } else {
        for item in types {
            if !existing.iter().any(|known| known == &item) {
                existing.push(item);
            }
        }
    }
}

/// `ssi_value_length` в nginx использует `ngx_conf_set_size_slot` и
/// `ngx_parse_size`: только десятичные цифры и необязательный суффикс k/K или
/// m/M (суффикс g/G для size-слота не поддерживается).
pub(super) fn parse_ssi_value_length(text: &str) -> Result<usize, ()> {
    let (number, factor) = if let Some(number) = text.strip_suffix(['k', 'K']) {
        (number, 1024usize)
    } else if let Some(number) = text.strip_suffix(['m', 'M']) {
        (number, 1024 * 1024)
    } else {
        (text, 1)
    };
    if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(());
    }
    let number: usize = number.parse().map_err(|_| ())?;
    number.checked_mul(factor).ok_or(())
}

pub(super) fn set_body_uri_vars(
    slot: &mut Option<String>,
    template_slot: &mut Option<vars::Template>,
    local: &mut bool,
    name: &str,
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<(), ConfigError> {
    if *local && (slot.is_some() || template_slot.is_some()) {
        return Err(placed.invalid(format!("{name} повторяется")));
    }
    let raw = one_string(args, placed)?;
    if raw.contains('$') {
        if !raw.starts_with('/') || raw.contains("://") {
            return Err(placed.invalid(format!("{name}: локальный URI")));
        }
        let template = vars::parse_template(&raw, false, known)
            .map_err(|err| placed.invalid(format!("{name}: {err}")))?;
        *slot = None;
        *template_slot = Some(template);
        *local = true;
        return Ok(());
    }
    local_body_uri(name, &raw, placed)?;
    *slot = Some(raw);
    *template_slot = None;
    *local = true;
    Ok(())
}

pub(super) fn local_body_uri(name: &str, raw: &str, placed: &Placed) -> Result<(), ConfigError> {
    if raw.contains('$') {
        return Err(placed.invalid(format!("{name}: есть в nginx, у нас пока нет")));
    }
    if !raw.starts_with('/') || raw.contains("://") {
        return Err(placed.invalid(format!("{name}: локальный URI")));
    }
    let decoded = decode_pct(raw).map_err(|_| placed.invalid(format!("{name}: путь")))?;
    if path_leaves_root(&decoded) {
        return Err(placed.invalid(format!("{name}: путь вне каталога")));
    }
    Ok(())
}

pub(super) fn path_leaves_root(path: &str) -> bool {
    path.as_bytes().contains(&0)
        || path
            .split(['/', '\\'])
            .any(|comp| comp == ".." || comp.contains([':', '\0']))
}

pub(super) fn decode_pct(input: &str) -> Result<String, ()> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return Err(());
            }
            let hi = hex_digit(bytes[index + 1])?;
            let lo = hex_digit(bytes[index + 2])?;
            out.push((hi << 4) | lo);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

pub(super) fn hex_digit(byte: u8) -> Result<u8, ()> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(()),
    }
}

pub(super) fn body_types(
    args: &[String],
    placed: &Placed,
    name: &str,
) -> Result<Vec<String>, ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid(format!("{name} пуст")));
    }
    let mut out = Vec::new();
    for arg in args {
        if arg == "*" {
            return Ok(vec!["*".to_string()]);
        }
        let base = arg
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if base.is_empty()
            || !base.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'.' | b'+')
            })
        {
            return Err(placed.invalid(format!("{name}: недопустимый MIME-тип ({arg})")));
        }
        if !out.iter().any(|item| item == &base) {
            out.push(base);
        }
    }
    Ok(out)
}

/// Биты «директива уже задана на этом уровне» для ядровых HTTP-переключателей
/// (nginx отвергает повтор в одном блоке как duplicate directive).
pub(super) const CORE_SERVER_TOKENS: u32 = 1 << 0;
pub(super) const CORE_ETAG: u32 = 1 << 1;
pub(super) const CORE_IF_MODIFIED_SINCE: u32 = 1 << 2;
pub(super) const CORE_ABSOLUTE_REDIRECT: u32 = 1 << 3;
pub(super) const CORE_PORT_IN_REDIRECT: u32 = 1 << 4;
pub(super) const CORE_SERVER_NAME_IN_REDIRECT: u32 = 1 << 5;
pub(super) const CORE_RECURSIVE_ERROR_PAGES: u32 = 1 << 6;
pub(super) const CORE_DISABLE_SYMLINKS: u32 = 1 << 7;
pub(super) const CORE_MERGE_SLASHES: u32 = 1 << 8;
pub(super) const CORE_UNDERSCORES_IN_HEADERS: u32 = 1 << 9;
pub(super) const CORE_IGNORE_INVALID_HEADERS: u32 = 1 << 10;
pub(super) const CORE_CHUNKED_TRANSFER_ENCODING: u32 = 1 << 11;
pub(super) const CORE_SENDFILE: u32 = 1 << 12;
pub(super) const CORE_SENDFILE_MAX_CHUNK: u32 = 1 << 13;
pub(super) const CORE_SMALL_FILE_CACHE_VALID: u32 = 1 << 14;

/// `add_header_inherit on|off|merge` (nginx 1.29.3+).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum HeaderInherit {
    On,
    Off,
    Merge,
}

#[derive(Clone)]
pub(super) struct ReplyDraft {
    /// Ядровые переключатели этого уровня; `None` наследуется от родителя.
    pub(super) server_tokens: Option<ServerTokens>,
    pub(super) etag: Option<bool>,
    pub(super) if_modified_since: Option<IfModifiedSince>,
    pub(super) absolute_redirect: Option<bool>,
    pub(super) port_in_redirect: Option<bool>,
    pub(super) server_name_in_redirect: Option<bool>,
    pub(super) recursive_error_pages: Option<bool>,
    pub(super) disable_symlinks: Option<(DisableSymlinks, Option<PathBuf>)>,
    pub(super) merge_slashes: Option<bool>,
    pub(super) underscores_in_headers: Option<bool>,
    pub(super) ignore_invalid_headers: Option<bool>,
    pub(super) chunked_transfer_encoding: Option<bool>,
    pub(super) sendfile: Option<bool>,
    pub(super) sendfile_max_chunk: Option<u64>,
    /// `None` наследуется; `Some(None)` — `off`; `Some(Some(окно))` — интервал сверки.
    pub(super) small_file_cache_valid: Option<Option<Duration>>,
    /// Биты CORE_* для этого уровня (сбрасываются в child_reply).
    pub(super) core_set: u32,
    /// `client_body_buffer_size` / `client_body_temp_path`; `None` наследуется.
    pub(super) client_body_buffer_size: Option<usize>,
    pub(super) client_body_temp_path: Option<(PathBuf, Vec<usize>)>,
    /// Биты 1/2 — директивы тела уже заданы на этом уровне (duplicate).
    pub(super) client_body_seen: u8,
    pub(super) gzip_on: Option<bool>,
    pub(super) gzip_level: Option<u32>,
    pub(super) gzip_min: Option<u64>,
    pub(super) gzip_types: Option<Vec<String>>,
    pub(super) gzip_vary: Option<bool>,
    pub(super) gzip_http: Option<u8>,
    pub(super) gzip_proxied: Option<bool>,
    pub(super) gzip_disable: Vec<regex::Regex>,
    pub(super) gzip_static: Option<GzipStatic>,
    pub(super) gunzip: Option<bool>,
    pub(super) gunzip_local: bool,
    pub(super) expires: Option<Expires>,
    /// `expires` уже задан именно на этом уровне (nginx отвергает дубли).
    pub(super) expires_local: bool,
    pub(super) max_ranges: Option<u32>,
    pub(super) limit_rate: Option<u64>,
    pub(super) limit_rate_after: Option<u64>,
    pub(super) headers: Vec<AddHeader>,
    pub(super) own_headers: Vec<AddHeader>,
    pub(super) headers_inherit: HeaderInherit,
    pub(super) headers_inherit_local: bool,
    pub(super) trailers: Vec<AddHeader>,
    pub(super) own_trailers: Vec<AddHeader>,
    pub(super) trailers_inherit: HeaderInherit,
    pub(super) trailers_inherit_local: bool,
    pub(super) keepalive_timeout: Option<Duration>,
    pub(super) keepalive_requests: Option<u32>,
    pub(super) slice: Option<u64>,
    /// Унаследованная (или встроенная) таблица плюс локальные `types`.
    pub(super) types: ContentTypes,
    /// `None` — на этом уровне своих `access_log` нет (наследуем); `Some`
    /// замещает унаследованный набор целиком; пустой вектор — `off`.
    pub(super) access_logs: Option<Vec<Arc<AccessLogSink>>>,
    /// Были ли уже директивы `access_log` именно на этом уровне.
    pub(super) access_log_own: bool,
    /// Действующий error_log контекста (наследуется как значение).
    pub(super) error_log: Option<ErrorLog>,
    /// Были ли уже директивы `error_log` именно на этом уровне.
    pub(super) error_log_own: bool,
}

pub(super) fn fresh_reply() -> ReplyDraft {
    ReplyDraft {
        server_tokens: None,
        etag: None,
        if_modified_since: None,
        absolute_redirect: None,
        port_in_redirect: None,
        server_name_in_redirect: None,
        recursive_error_pages: None,
        disable_symlinks: None,
        merge_slashes: None,
        underscores_in_headers: None,
        ignore_invalid_headers: None,
        chunked_transfer_encoding: None,
        sendfile: None,
        sendfile_max_chunk: None,
        small_file_cache_valid: None,
        core_set: 0,
        client_body_buffer_size: None,
        client_body_temp_path: None,
        client_body_seen: 0,
        gzip_on: None,
        gzip_level: None,
        gzip_min: None,
        gzip_types: None,
        gzip_vary: None,
        gzip_http: None,
        gzip_proxied: None,
        gzip_disable: Vec::new(),
        gzip_static: None,
        gunzip: None,
        gunzip_local: false,
        expires: None,
        expires_local: false,
        max_ranges: None,
        limit_rate: None,
        limit_rate_after: None,
        headers: Vec::new(),
        own_headers: Vec::new(),
        headers_inherit: HeaderInherit::On,
        headers_inherit_local: false,
        trailers: Vec::new(),
        own_trailers: Vec::new(),
        trailers_inherit: HeaderInherit::On,
        trailers_inherit_local: false,
        keepalive_timeout: None,
        keepalive_requests: None,
        slice: None,
        types: ContentTypes::default(),
        access_logs: None,
        access_log_own: false,
        error_log: None,
        error_log_own: false,
    }
}

pub(super) fn effective_headers(draft: &ReplyDraft) -> Vec<AddHeader> {
    if draft.own_headers.is_empty() {
        if draft.headers_inherit == HeaderInherit::Off {
            return Vec::new();
        }
        return draft.headers.clone();
    }
    match draft.headers_inherit {
        // nginx: ngx_array_push_n(conf->headers, prev->headers->nelts) —
        // сначала заголовки текущего уровня, затем унаследованные.
        HeaderInherit::Merge => {
            let mut all = draft.own_headers.clone();
            all.extend(draft.headers.iter().cloned());
            all
        }
        HeaderInherit::On | HeaderInherit::Off => draft.own_headers.clone(),
    }
}

pub(super) fn effective_trailers(draft: &ReplyDraft) -> Vec<AddHeader> {
    if draft.own_trailers.is_empty() {
        if draft.trailers_inherit == HeaderInherit::Off {
            return Vec::new();
        }
        return draft.trailers.clone();
    }
    match draft.trailers_inherit {
        HeaderInherit::Merge => {
            let mut all = draft.own_trailers.clone();
            all.extend(draft.trailers.iter().cloned());
            all
        }
        HeaderInherit::On | HeaderInherit::Off => draft.own_trailers.clone(),
    }
}

pub(super) fn child_reply(parent: &ReplyDraft) -> ReplyDraft {
    let mut child = parent.clone();
    child.headers = effective_headers(parent);
    child.own_headers.clear();
    child.headers_inherit_local = false;
    child.trailers = effective_trailers(parent);
    child.own_trailers.clear();
    child.trailers_inherit_local = false;
    child.access_log_own = false;
    child.error_log_own = false;
    child.gunzip_local = false;
    child.expires_local = false;
    // Ядровые значения унаследованы, но на новом уровне их можно задать снова.
    child.core_set = 0;
    child.client_body_seen = 0;
    child
}

pub(super) fn finish_reply(draft: &ReplyDraft, body: &BodyDraft) -> Reply {
    let client_body_defaults = ClientBody::default();
    let (client_body_temp_path, client_body_temp_levels) =
        draft.client_body_temp_path.clone().unwrap_or_else(|| {
            (
                client_body_defaults.temp_path.clone(),
                client_body_defaults.temp_levels.clone(),
            )
        });
    let mut types = draft
        .gzip_types
        .clone()
        .unwrap_or_else(|| vec!["text/html".to_string()]);
    if !types.iter().any(|item| item == "text/html") {
        types.push("text/html".to_string());
    }
    let core = HttpCore {
        server_tokens: draft.server_tokens.unwrap_or(ServerTokens::On),
        etag: draft.etag.unwrap_or(true),
        if_modified_since: draft.if_modified_since.unwrap_or(IfModifiedSince::Exact),
        absolute_redirect: draft.absolute_redirect.unwrap_or(true),
        port_in_redirect: draft.port_in_redirect.unwrap_or(true),
        server_name_in_redirect: draft.server_name_in_redirect.unwrap_or(false),
        recursive_error_pages: draft.recursive_error_pages.unwrap_or(false),
        disable_symlinks: draft
            .disable_symlinks
            .as_ref()
            .map(|(mode, _)| *mode)
            .unwrap_or(DisableSymlinks::Off),
        disable_symlinks_from: draft
            .disable_symlinks
            .as_ref()
            .and_then(|(_, from)| from.clone()),
        merge_slashes: draft.merge_slashes.unwrap_or(true),
        underscores_in_headers: draft.underscores_in_headers.unwrap_or(false),
        ignore_invalid_headers: draft.ignore_invalid_headers.unwrap_or(true),
        chunked_transfer_encoding: draft.chunked_transfer_encoding.unwrap_or(true),
        sendfile: draft.sendfile.unwrap_or(false),
        sendfile_max_chunk: draft.sendfile_max_chunk.unwrap_or(2 * 1024 * 1024),
        small_file_cache_valid: draft
            .small_file_cache_valid
            .unwrap_or(Some(Duration::from_millis(500))),
    };
    Reply {
        core,
        client_body: ClientBody {
            buffer_size: draft
                .client_body_buffer_size
                .unwrap_or(client_body_defaults.buffer_size),
            temp_path: client_body_temp_path,
            temp_levels: client_body_temp_levels,
        },
        gzip: crate::config::Gzip {
            on: draft.gzip_on.unwrap_or(false),
            gunzip: draft.gunzip.unwrap_or(false),
            level: draft.gzip_level.unwrap_or(1),
            min_length: draft.gzip_min.unwrap_or(20),
            types,
            vary: draft.gzip_vary.unwrap_or(false),
            http_version: draft.gzip_http.unwrap_or(11),
            proxied_any: draft.gzip_proxied.unwrap_or(false),
            disable: draft.gzip_disable.clone(),
        },
        gzip_static: draft.gzip_static.unwrap_or(GzipStatic::Off),
        expires: draft.expires.unwrap_or(Expires::Off),
        max_ranges: draft.max_ranges.unwrap_or(u32::MAX),
        limit_rate: draft.limit_rate.unwrap_or(0),
        limit_rate_after: draft.limit_rate_after.unwrap_or(0),
        headers: effective_headers(draft),
        trailers: effective_trailers(draft),
        keepalive_timeout: draft
            .keepalive_timeout
            .unwrap_or_else(|| Duration::from_secs(75)),
        keepalive_requests: draft.keepalive_requests.unwrap_or(1000),
        slice: draft.slice.unwrap_or(0),
        body: finish_body(body),
        types: draft.types.clone(),
        access_logs: draft.access_logs.clone().unwrap_or_default(),
        error_log: draft.error_log.clone(),
    }
}

pub(super) fn seal_reply(mut reply: Reply, files: Option<&Files>, kind: &LocationKind) -> Reply {
    if let Some(files) = files {
        reply.body.jail = Some(BodyJail {
            base: files.base.clone(),
            kind: kind.clone(),
        });
    }
    reply
}

pub(super) fn is_reply_directive(name: &str) -> bool {
    matches!(
        name,
        "gzip"
            | "gzip_comp_level"
            | "gzip_min_length"
            | "gzip_types"
            | "gzip_vary"
            | "gzip_http_version"
            | "gzip_proxied"
            | "gzip_disable"
            | "gzip_static"
            | "gunzip"
            | "expires"
            | "max_ranges"
            | "limit_rate"
            | "limit_rate_after"
            | "add_header"
            | "add_header_inherit"
            | "add_trailer"
            | "add_trailer_inherit"
            | "keepalive_timeout"
            | "keepalive_requests"
            | "slice"
            | "server_tokens"
            | "etag"
            | "if_modified_since"
            | "absolute_redirect"
            | "port_in_redirect"
            | "server_name_in_redirect"
            | "recursive_error_pages"
            | "disable_symlinks"
            | "chunked_transfer_encoding"
            | "sendfile"
            | "sendfile_max_chunk"
            | "small_file_cache_valid"
            | "client_body_buffer_size"
            | "client_body_temp_path"
    )
}

/// Ядровые директивы, допустимые только в http/server (как в nginx).
pub(super) fn is_server_core_directive(name: &str) -> bool {
    matches!(
        name,
        "merge_slashes" | "underscores_in_headers" | "ignore_invalid_headers"
    )
}

/// Отметить, что директива задана на этом уровне; повтор — ошибка nginx.
pub(super) fn set_core_bit(
    draft: &mut ReplyDraft,
    bit: u32,
    placed: &Placed,
    name: &str,
) -> Result<(), ConfigError> {
    if draft.core_set & bit != 0 {
        return Err(placed.invalid(format!("{name} повторяется")));
    }
    draft.core_set |= bit;
    Ok(())
}

pub(super) fn apply_server_core(
    name: &str,
    args: &[String],
    placed: &Placed,
    draft: &mut ReplyDraft,
) -> Result<(), ConfigError> {
    let (bit, slot) = match name {
        "merge_slashes" => (&CORE_MERGE_SLASHES, 0),
        "underscores_in_headers" => (&CORE_UNDERSCORES_IN_HEADERS, 1),
        "ignore_invalid_headers" => (&CORE_IGNORE_INVALID_HEADERS, 2),
        _ => return Err(placed.invalid(format!("директива {name} не в этом блоке"))),
    };
    let value = on_off(args, placed, name)?;
    set_core_bit(draft, *bit, placed, name)?;
    match slot {
        0 => draft.merge_slashes = Some(value),
        1 => draft.underscores_in_headers = Some(value),
        _ => draft.ignore_invalid_headers = Some(value),
    }
    Ok(())
}

pub(super) fn parse_disable_symlinks(
    args: &[String],
    placed: &Placed,
) -> Result<(DisableSymlinks, Option<PathBuf>), ConfigError> {
    let Some(first) = args.first() else {
        return Err(placed.invalid("disable_symlinks: off | on | if_not_owner [from=part]"));
    };
    let mode = match first.as_str() {
        "off" => DisableSymlinks::Off,
        "on" => DisableSymlinks::On,
        "if_not_owner" => DisableSymlinks::IfNotOwner,
        other => {
            return Err(placed.invalid(format!(
                "disable_symlinks: off, on или if_not_owner (получено {other:?})"
            )))
        }
    };
    if mode == DisableSymlinks::Off && args.len() != 1 {
        return Err(placed.invalid("disable_symlinks: from= несовместим с off"));
    }
    let from = match args.get(1) {
        Some(spec) => {
            let Some(part) = spec.strip_prefix("from=") else {
                return Err(placed.invalid("disable_symlinks: второй аргумент только from=part"));
            };
            if part.is_empty() {
                return Err(placed.invalid("disable_symlinks: from= пуст"));
            }
            if part.contains('\0') {
                return Err(placed.invalid("disable_symlinks: NUL в from="));
            }
            if part.contains('$') {
                return Err(placed.invalid(
                    "disable_symlinks: from= с переменными не поддерживается (нужен литеральный путь)",
                ));
            }
            Some(PathBuf::from(part))
        }
        None => None,
    };
    if args.len() > 2 {
        return Err(placed.invalid("disable_symlinks: off | on | if_not_owner [from=part]"));
    }
    if mode == DisableSymlinks::IfNotOwner && !cfg!(unix) {
        return Err(placed.invalid(
            "disable_symlinks if_not_owner: на Windows владелец символической ссылки недоступен; используйте off или on",
        ));
    }
    Ok((mode, from))
}

pub(super) fn apply_reply(
    name: &str,
    args: &[String],
    placed: &Placed,
    draft: &mut ReplyDraft,
    known: &HashSet<String>,
    base: &Path,
) -> Result<(), ConfigError> {
    match name {
        "server_tokens" => {
            let value = one_string(args, placed)?;
            let parsed = match value.as_str() {
                "on" => ServerTokens::On,
                "off" => ServerTokens::Off,
                "build" => ServerTokens::Build,
                other => {
                    return Err(placed.invalid(format!(
                        "server_tokens: on, off или build (произвольная строка {other:?} не поддерживается)"
                    )))
                }
            };
            set_core_bit(draft, CORE_SERVER_TOKENS, placed, name)?;
            draft.server_tokens = Some(parsed);
        }
        "etag" => {
            let value = on_off(args, placed, name)?;
            set_core_bit(draft, CORE_ETAG, placed, name)?;
            draft.etag = Some(value);
        }
        "if_modified_since" => {
            let value = one_string(args, placed)?;
            let parsed = match value.as_str() {
                "off" => IfModifiedSince::Off,
                "exact" => IfModifiedSince::Exact,
                "before" => IfModifiedSince::Before,
                _ => return Err(placed.invalid("if_modified_since: off, exact или before")),
            };
            set_core_bit(draft, CORE_IF_MODIFIED_SINCE, placed, name)?;
            draft.if_modified_since = Some(parsed);
        }
        "absolute_redirect" => {
            let value = on_off(args, placed, name)?;
            set_core_bit(draft, CORE_ABSOLUTE_REDIRECT, placed, name)?;
            draft.absolute_redirect = Some(value);
        }
        "port_in_redirect" => {
            let value = on_off(args, placed, name)?;
            set_core_bit(draft, CORE_PORT_IN_REDIRECT, placed, name)?;
            draft.port_in_redirect = Some(value);
        }
        "server_name_in_redirect" => {
            let value = on_off(args, placed, name)?;
            set_core_bit(draft, CORE_SERVER_NAME_IN_REDIRECT, placed, name)?;
            draft.server_name_in_redirect = Some(value);
        }
        "recursive_error_pages" => {
            let value = on_off(args, placed, name)?;
            set_core_bit(draft, CORE_RECURSIVE_ERROR_PAGES, placed, name)?;
            draft.recursive_error_pages = Some(value);
        }
        "disable_symlinks" => {
            let parsed = parse_disable_symlinks(args, placed)?;
            set_core_bit(draft, CORE_DISABLE_SYMLINKS, placed, name)?;
            draft.disable_symlinks = Some(parsed);
        }
        "chunked_transfer_encoding" => {
            let value = on_off(args, placed, name)?;
            set_core_bit(draft, CORE_CHUNKED_TRANSFER_ENCODING, placed, name)?;
            draft.chunked_transfer_encoding = Some(value);
        }
        "sendfile" => {
            let value = on_off(args, placed, name)?;
            set_core_bit(draft, CORE_SENDFILE, placed, name)?;
            draft.sendfile = Some(value);
        }
        "sendfile_max_chunk" => {
            let [text] = args else {
                return Err(placed.invalid("sendfile_max_chunk: один размер"));
            };
            if text == "off" {
                return Err(placed.invalid(format!("sendfile_max_chunk: не размер ({text})")));
            }
            let value = parse_size(text)
                .map_err(|_| placed.invalid(format!("sendfile_max_chunk: не размер ({text})")))?;
            if value == 0 {
                return Err(placed.invalid(format!("sendfile_max_chunk: не размер ({text})")));
            }
            set_core_bit(draft, CORE_SENDFILE_MAX_CHUNK, placed, name)?;
            draft.sendfile_max_chunk = Some(value);
        }
        "small_file_cache_valid" => {
            let [text] = args else {
                return Err(placed.invalid("small_file_cache_valid: одно значение"));
            };
            let value = if text == "off" {
                None
            } else {
                let parsed = parse_time(text).map_err(|_| {
                    placed.invalid(format!("small_file_cache_valid: не время ({text})"))
                })?;
                if parsed.is_zero() {
                    return Err(
                        placed.invalid(format!("small_file_cache_valid: не время ({text})"))
                    );
                }
                Some(parsed)
            };
            set_core_bit(draft, CORE_SMALL_FILE_CACHE_VALID, placed, name)?;
            draft.small_file_cache_valid = Some(value);
        }
        "client_body_buffer_size" => {
            if draft.client_body_seen & 1 != 0 {
                return Err(placed.invalid("client_body_buffer_size повторяется"));
            }
            let [text] = args else {
                return Err(placed.invalid("client_body_buffer_size: один размер"));
            };
            let value = parse_size(text).map_err(|_| {
                placed.invalid(format!("client_body_buffer_size: не размер ({text})"))
            })?;
            let size = usize::try_from(value)
                .map_err(|_| placed.invalid("client_body_buffer_size: слишком большой размер"))?;
            draft.client_body_buffer_size = Some(size);
            draft.client_body_seen |= 1;
        }
        "client_body_temp_path" => {
            if draft.client_body_seen & 2 != 0 {
                return Err(placed.invalid("client_body_temp_path повторяется"));
            }
            if args.is_empty() || args.len() > 4 {
                return Err(placed
                    .invalid("client_body_temp_path: путь и до трёх уровней каталогов (1..3)"));
            }
            reject_var_path(&args[0], placed, name)?;
            let path = config_file(base, &args[0], placed, name)?;
            let mut levels = Vec::new();
            for level in &args[1..] {
                if level.is_empty() || !level.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(placed
                        .invalid(format!("client_body_temp_path: неверный уровень ({level})")));
                }
                let value = parse_u32(level).map_err(|_| {
                    placed.invalid(format!("client_body_temp_path: неверный уровень ({level})"))
                })?;
                if !(1..=3).contains(&value) {
                    return Err(placed
                        .invalid(format!("client_body_temp_path: уровень вне 1..3 ({level})")));
                }
                levels.push(value as usize);
            }
            draft.client_body_temp_path = Some((path, levels));
            draft.client_body_seen |= 2;
        }
        "gzip" => draft.gzip_on = Some(on_off(args, placed, name)?),
        "gzip_comp_level" => {
            let level = one_u32(args, placed)?;
            if !(1..=9).contains(&level) {
                return Err(placed.invalid("gzip_comp_level вне диапазона"));
            }
            draft.gzip_level = Some(level);
        }
        "gzip_min_length" => draft.gzip_min = Some(one_size(args, placed)?),
        "gzip_types" => draft.gzip_types = Some(mime_list(args, placed)?),
        "gzip_vary" => draft.gzip_vary = Some(on_off(args, placed, name)?),
        "gzip_http_version" => {
            let value = one_string(args, placed)?;
            draft.gzip_http = Some(match value.as_str() {
                "1.0" => 10,
                "1.1" => 11,
                _ => return Err(placed.invalid("gzip_http_version: 1.0 или 1.1")),
            });
        }
        "gzip_proxied" => {
            let value = one_string(args, placed)?;
            draft.gzip_proxied = Some(match value.as_str() {
                "off" => false,
                "any" => true,
                _ => return Err(placed.invalid("gzip_proxied: есть в nginx, у нас пока нет")),
            });
        }
        "gzip_disable" => {
            if args.is_empty() {
                return Err(placed.invalid("gzip_disable пуст"));
            }
            for arg in args {
                draft
                    .gzip_disable
                    .push(compile_regex(arg, false).map_err(|err| placed.wrap(err))?);
            }
        }
        "gzip_static" => {
            let value = one_string(args, placed)?;
            draft.gzip_static = Some(match value.as_str() {
                "off" => GzipStatic::Off,
                "on" => GzipStatic::On,
                "always" => GzipStatic::Always,
                _ => return Err(placed.invalid("gzip_static: on, off или always")),
            });
        }
        "gunzip" => {
            if draft.gunzip_local {
                return Err(placed.invalid("gunzip повторяется"));
            }
            draft.gunzip = Some(on_off(args, placed, name)?);
            draft.gunzip_local = true;
        }
        "expires" => {
            if draft.expires_local {
                return Err(placed.invalid("expires повторяется"));
            }
            draft.expires = Some(parse_expires(args, placed)?);
            draft.expires_local = true;
        }
        "max_ranges" => draft.max_ranges = Some(one_u32(args, placed)?),
        "limit_rate" => draft.limit_rate = Some(one_size(args, placed)?),
        "limit_rate_after" => draft.limit_rate_after = Some(one_size(args, placed)?),
        "add_header" => draft
            .own_headers
            .push(parse_add_header(args, placed, known)?),
        "add_header_inherit" => {
            if draft.headers_inherit_local {
                return Err(placed.invalid("add_header_inherit повторяется"));
            }
            let value = one_string(args, placed)?;
            draft.headers_inherit = match value.as_str() {
                "on" => HeaderInherit::On,
                "off" => HeaderInherit::Off,
                "merge" => HeaderInherit::Merge,
                _ => return Err(placed.invalid("add_header_inherit: on, off или merge")),
            };
            draft.headers_inherit_local = true;
        }
        "add_trailer" => draft
            .own_trailers
            .push(parse_add_trailer(args, placed, known)?),
        "add_trailer_inherit" => {
            if draft.trailers_inherit_local {
                return Err(placed.invalid("add_trailer_inherit повторяется"));
            }
            let value = one_string(args, placed)?;
            draft.trailers_inherit = match value.as_str() {
                "on" => HeaderInherit::On,
                "off" => HeaderInherit::Off,
                "merge" => HeaderInherit::Merge,
                _ => return Err(placed.invalid("add_trailer_inherit: on, off или merge")),
            };
            draft.trailers_inherit_local = true;
        }
        "keepalive_timeout" => {
            if args.len() != 1 {
                return Err(placed.invalid("keepalive_timeout: одно значение"));
            }
            let value = one_time(args, placed)?;
            draft.keepalive_timeout = Some(if value.is_zero() {
                value
            } else {
                check_duration("keepalive_timeout", value).map_err(|err| placed.wrap(err))?
            });
        }
        "keepalive_requests" => {
            let value = one_u32(args, placed)?;
            if value == 0 {
                return Err(placed.invalid("keepalive_requests вне диапазона"));
            }
            draft.keepalive_requests = Some(value);
        }
        "slice" => {
            draft.slice = Some(one_size(args, placed)?);
        }
        _ => return Err(placed.invalid(format!("директива {name} не в этом блоке"))),
    }
    Ok(())
}

pub(super) fn parse_expires(args: &[String], placed: &Placed) -> Result<Expires, ConfigError> {
    match args {
        [value] => match value.as_str() {
            "off" => Ok(Expires::Off),
            "epoch" => Ok(Expires::Epoch),
            "max" => Ok(Expires::Max),
            _ => parse_expires_value(value, false, placed),
        },
        [modified, value] if modified == "modified" => parse_expires_value(value, true, placed),
        _ => Err(placed.invalid("expires: [modified] time | epoch | max | off")),
    }
}

pub(super) fn parse_expires_value(
    value: &str,
    modified: bool,
    placed: &Placed,
) -> Result<Expires, ConfigError> {
    if let Some(rest) = value.strip_prefix('@') {
        if modified {
            return Err(placed.invalid("expires: @ нельзя использовать с modified"));
        }
        let secs = parse_expires_seconds(rest)
            .ok_or_else(|| placed.invalid(format!("expires: не время ({value})")))?;
        if secs > 24 * 60 * 60 {
            return Err(placed.invalid("expires: @ время больше 24h"));
        }
        return Ok(Expires::Daily(secs));
    }
    let (negative, rest) = match value.as_bytes().first() {
        Some(b'+') => (false, &value[1..]),
        Some(b'-') => (true, &value[1..]),
        _ => (false, value),
    };
    let secs = parse_expires_seconds(rest)
        .ok_or_else(|| placed.invalid(format!("expires: не время ({value})")))?;
    let signed = if negative {
        secs.checked_neg()
            .ok_or_else(|| placed.invalid("expires: переполнение времени"))?
    } else {
        secs
    };
    Ok(if modified {
        Expires::Modified(signed)
    } else {
        Expires::Access(signed)
    })
}

/// `ngx_parse_time(..., 1)` для `expires`: последовательность чисел с единицами
/// `y M w d h m s` в этом порядке; хвост без единицы — секунды. Как и в nginx,
/// единица без предшествующего числа допустима (`h30m` == 30m), а `ms` — нет.
pub(super) fn parse_expires_seconds(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    let mut index = 0usize;
    let mut value = 0i64;
    let mut total = 0i64;
    let mut step = 0u8;
    let mut digit = false;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte.is_ascii_digit() {
            digit = true;
            value = value.checked_mul(10)?.checked_add(i64::from(byte - b'0'))?;
            index += 1;
            continue;
        }
        if byte == b'm' && bytes.get(index + 1) == Some(&b's') {
            return None;
        }
        let (rank, scale): (u8, i64) = match byte {
            b'y' => (1, 365 * 24 * 60 * 60),
            b'M' => (2, 30 * 24 * 60 * 60),
            b'w' => (3, 7 * 24 * 60 * 60),
            b'd' => (4, 24 * 60 * 60),
            b'h' => (5, 60 * 60),
            b'm' => (6, 60),
            b's' => (7, 1),
            _ => return None,
        };
        if step >= rank {
            return None;
        }
        step = rank;
        total = total.checked_add(value.checked_mul(scale)?)?;
        value = 0;
        index += 1;
    }
    if !digit {
        return None;
    }
    total.checked_add(value)
}

pub(super) fn on_off(args: &[String], placed: &Placed, name: &str) -> Result<bool, ConfigError> {
    match one_string(args, placed)?.as_str() {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err(placed.invalid(format!("{name}: on или off"))),
    }
}

pub(super) fn mime_list(args: &[String], placed: &Placed) -> Result<Vec<String>, ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid("gzip_types пуст"));
    }
    let mut out = Vec::new();
    for arg in args {
        let base = arg
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if base.is_empty()
            || !base.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'.' | b'+')
            })
        {
            return Err(placed.invalid("gzip_types"));
        }
        if !out.iter().any(|item| item == &base) {
            out.push(base);
        }
    }
    if !out.iter().any(|item| item == "text/html") {
        out.push("text/html".to_string());
    }
    Ok(out)
}

/// Применить блок `types { ... }` к черновику уровня (http/server/location).
///
/// `include` внутри блока парсер раскрывает заранее; если включённый файл сам
/// оборачивает записи в `types { ... }`, такой вложенный блок разворачиваем
/// (типичный `include mime.types;` внутри `types { ... }`). Записи добавляются
/// к унаследованной таблице, совпавшее расширение (без учёта регистра)
/// переопределяется; несколько блоков на одном уровне накапливаются.
/// Строка блока: MIME-тип, затем одно или несколько расширений без ведущей
/// точки (`text/html html htm;`).
pub(super) fn apply_types_block(body: &[Stmt], draft: &mut ReplyDraft) -> Result<(), ConfigError> {
    for stmt in body {
        let placed = place_of(stmt);
        match stmt {
            Stmt::Dir { name, args, .. } => {
                apply_type_entry(name, args, &placed, draft)?;
            }
            Stmt::Block {
                name, args, body, ..
            } if name == "types" => {
                if !args.is_empty() {
                    return Err(placed.invalid("у types нет аргументов"));
                }
                apply_types_block(body, draft)?;
            }
            other => return Err(reject(other)),
        }
    }
    Ok(())
}

pub(super) fn apply_type_entry(
    mime: &str,
    extensions: &[String],
    placed: &Placed,
    draft: &mut ReplyDraft,
) -> Result<(), ConfigError> {
    if !valid_mime(mime) {
        return Err(placed.invalid(format!("types: недопустимый MIME-тип {mime:?}")));
    }
    if extensions.is_empty() {
        return Err(placed.invalid(format!("types: у MIME-типа {mime} нет расширений")));
    }
    for ext in extensions {
        if ext.is_empty() {
            return Err(placed.invalid("types: пустое расширение"));
        }
        if ext.starts_with('.') {
            return Err(
                placed.invalid(format!("types: расширение {ext} пишется без ведущей точки"))
            );
        }
        if !valid_extension(ext) {
            return Err(placed.invalid(format!("types: недопустимое расширение {ext:?}")));
        }
    }
    let map = Arc::make_mut(&mut draft.types.map);
    for ext in extensions {
        map.insert(ext.to_ascii_lowercase(), mime.to_string());
    }
    Ok(())
}

/// Расширение — одно слово без ведущей точки; регистр приводится к нижнему
/// при записи в таблицу, поэтому `HTML` и `html` в конфиге равноправны.
pub(super) fn valid_extension(ext: &str) -> bool {
    ext.bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'+'))
}

pub(super) fn mime_token(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

/// MIME-значение: `type/subtype`; у `default_type` допустимы параметры после
/// `;` (например, `"text/plain; charset=utf-8"`). Пробелы вокруг `;` можно.
pub(super) fn valid_mime(text: &str) -> bool {
    let mut parts = text.split(';');
    let base = parts.next().unwrap_or("").trim();
    let Some((kind, subtype)) = base.split_once('/') else {
        return false;
    };
    if !mime_token(kind) || !mime_token(subtype) {
        return false;
    }
    parts.all(|param| {
        let param = param.trim();
        !param.is_empty() && !param.bytes().any(|byte| byte.is_ascii_control())
    })
}

pub(super) fn apply_default_type(
    args: &[String],
    placed: &Placed,
    draft: &mut ReplyDraft,
) -> Result<(), ConfigError> {
    let [value] = args else {
        return Err(placed.invalid("default_type: один MIME-тип"));
    };
    if !valid_mime(value) {
        return Err(placed.invalid(format!("default_type: недопустимый MIME-тип {value:?}")));
    }
    draft.types.default_type = Some(value.clone());
    Ok(())
}

pub(super) fn parse_add_header(
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<AddHeader, ConfigError> {
    parse_add_field("add_header", args, placed, known)
}

pub(super) fn parse_add_trailer(
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<AddHeader, ConfigError> {
    parse_add_field("add_trailer", args, placed, known)
}

pub(super) fn parse_add_field(
    kind: &str,
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<AddHeader, ConfigError> {
    let always = match args {
        [_, _] => false,
        [_, _, flag] if flag == "always" => true,
        _ => return Err(placed.invalid(format!("{kind}: имя и значение"))),
    };
    let name = &args[0];
    let value = &args[1];
    if name.contains('$') {
        return Err(placed.invalid(format!("{kind}: есть в nginx, у нас пока нет")));
    }
    if name.bytes().any(bad_header_byte) || value.bytes().any(bad_header_byte) {
        return Err(placed.invalid(format!("{kind}: перевод строки")));
    }
    if !header_token(name) {
        return Err(placed.invalid(format!("{kind}: имя")));
    }
    let value = vars::parse_template(value, false, known)
        .map_err(|err| placed.invalid(format!("{kind}: {err}")))?;
    Ok(AddHeader {
        name: name.clone(),
        value,
        always,
    })
}

pub(super) fn bad_header_byte(byte: u8) -> bool {
    matches!(byte, b'\r' | b'\n' | 0)
}
