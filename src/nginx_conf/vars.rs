use super::*;

pub(super) fn collect_var_names(stmts: &[Stmt], out: &mut HashSet<String>) {
    for stmt in stmts {
        match stmt {
            Stmt::Dir { name, args, .. } if name == "set" => {
                if let Some(var) = args.first().and_then(|raw| vars::def_name(raw)) {
                    out.insert(var);
                }
            }
            Stmt::Dir { name, args, .. } if name == "auth_request_set" => {
                if let Some(var) = args.first().and_then(|raw| vars::def_name(raw)) {
                    out.insert(var);
                }
            }
            Stmt::Block {
                name, args, body, ..
            } if name == "map" || name == "split_clients" => {
                if let Some(var) = args.get(1).and_then(|raw| vars::def_name(raw)) {
                    out.insert(var);
                }
                collect_var_names(body, out);
            }
            Stmt::Block {
                name, args, body, ..
            } if name == "geo" => {
                let raw = if args.len() == 1 {
                    args.first()
                } else {
                    args.get(1)
                };
                if let Some(var) = raw.and_then(|raw| vars::def_name(raw)) {
                    out.insert(var);
                }
                collect_var_names(body, out);
            }
            Stmt::Block { body, .. } => collect_var_names(body, out),
            _ => {}
        }
    }
}

/// Имена, которые задаются `set`: в лог-фазе их значения не сохраняются,
/// поэтому `log_format` с ними отвергается, а не печатает пустоту.
pub(super) fn collect_set_var_names(stmts: &[Stmt], out: &mut HashSet<String>) {
    for stmt in stmts {
        match stmt {
            Stmt::Dir { name, args, .. } if name == "set" => {
                if let Some(var) = args.first().and_then(|raw| vars::def_name(raw)) {
                    out.insert(var);
                }
            }
            Stmt::Block { body, .. } => collect_set_var_names(body, out),
            _ => {}
        }
    }
}

/// Имена, объявляемые `auth_request_set`: в отличие от `set`, их значения
/// сохраняются до log-фазы, поэтому log_format их принимает.
pub(super) fn collect_auth_set_var_names(stmts: &[Stmt], out: &mut HashSet<String>) {
    for stmt in stmts {
        match stmt {
            Stmt::Dir { name, args, .. } if name == "auth_request_set" => {
                if let Some(var) = args.first().and_then(|raw| vars::def_name(raw)) {
                    out.insert(var);
                }
            }
            Stmt::Block { body, .. } => collect_auth_set_var_names(body, out),
            _ => {}
        }
    }
}

pub(super) fn claim_var(
    owners: &mut HashMap<String, &'static str>,
    name: &str,
    kind: &'static str,
    placed: &Placed,
) -> Result<(), ConfigError> {
    match owners.get(name).copied() {
        Some("set") if matches!(kind, "set" | "auth_request_set") => Ok(()),
        Some("auth_request_set") if matches!(kind, "set" | "auth_request_set") => Ok(()),
        Some(_) => Err(placed.invalid(format!("переменная {name} повторяется"))),
        None => {
            owners.insert(name.to_string(), kind);
            Ok(())
        }
    }
}

pub(super) fn reject_var_path(value: &str, placed: &Placed, name: &str) -> Result<(), ConfigError> {
    if value.contains('$') {
        Err(placed.invalid(format!("{name}: есть в nginx, у нас пока нет")))
    } else {
        Ok(())
    }
}

pub(super) fn is_script_directive(name: &str) -> bool {
    matches!(name, "set" | "rewrite" | "break" | "return")
}

pub(super) fn parse_script_dir(
    name: &str,
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
    owners: &mut HashMap<String, &'static str>,
) -> Result<Op, ConfigError> {
    match name {
        "set" => parse_set(args, placed, known, owners),
        "rewrite" => parse_rewrite(args, placed, known),
        "break" => {
            if !args.is_empty() {
                return Err(placed.invalid("break"));
            }
            Ok(Op::Break)
        }
        "return" => Ok(Op::Return(parse_return(args, placed, known)?)),
        _ => Err(placed.invalid(format!("{name} есть в nginx, у нас пока нет"))),
    }
}

pub(super) fn parse_set(
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
    owners: &mut HashMap<String, &'static str>,
) -> Result<Op, ConfigError> {
    let [name, value] = args else {
        return Err(placed.invalid("set: имя и значение"));
    };
    let Some(name) = vars::def_name(name) else {
        return Err(placed.invalid("set: имя"));
    };
    // nginx не даёт set переопределить неизменяемые встроенные переменные
    // (включая document_root/request_filename и динамические http_/arg_/...).
    if vars::is_builtin(&name) || name.starts_with("upstream_") {
        return Err(placed.invalid(format!("set: встроенная переменная {name} повторяется")));
    }
    claim_var(owners, &name, "set", placed)?;
    let value = vars::parse_template(value, true, known)
        .map_err(|err| placed.invalid(format!("set: {err}")))?;
    Ok(Op::Set { name, value })
}

pub(super) fn parse_auth_request_set(
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
    owners: &mut HashMap<String, &'static str>,
) -> Result<AuthSet, ConfigError> {
    let [raw_name, value] = args else {
        return Err(placed.invalid("auth_request_set: имя и значение"));
    };
    let Some(name) = vars::def_name(raw_name) else {
        return Err(placed.invalid("auth_request_set: имя"));
    };
    // nginx не даёт auth_request_set переопределить неизменяемую встроенную
    // переменную (в том числе динамические http_/arg_/cookie_/sent_http_ и
    // upstream_*): ngx_http_add_variable отвергает duplicate variable.
    if vars::is_builtin(&name) || name.starts_with("upstream_") {
        return Err(placed.invalid(format!(
            "auth_request_set: встроенная переменная {name} повторяется"
        )));
    }
    claim_var(owners, &name, "auth_request_set", placed)?;
    let value = vars::parse_auth_template(value, known)
        .map_err(|err| placed.invalid(format!("auth_request_set: {err}")))?;
    Ok(AuthSet { name, value })
}

pub(super) fn parse_rewrite(
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<Op, ConfigError> {
    let (pattern, replacement, flag) = match args {
        [pattern, replacement] => (pattern, replacement, RewriteFlag::Last),
        [pattern, replacement, flag] => (pattern, replacement, rewrite_flag(flag, placed)?),
        _ => return Err(placed.invalid("rewrite: выражение, замена и флаг")),
    };
    if pattern
        .bytes()
        .any(|byte| matches!(byte, b'\r' | b'\n' | 0))
        || replacement
            .bytes()
            .any(|byte| matches!(byte, b'\r' | b'\n' | 0))
    {
        return Err(placed.invalid("rewrite: перевод строки"));
    }
    let pattern = vars::compile_pattern(pattern, false)
        .map_err(|err| placed.invalid(format!("rewrite: {err}")))?;
    // nginx снимает литеральный `?` в конце replacement при разборе
    // конфига: он означает «не дописывать старые аргументы».
    let (replacement, drop_args) = match replacement.strip_suffix('?') {
        Some(stripped) => (stripped, true),
        None => (replacement.as_str(), false),
    };
    if replacement.is_empty() {
        return Err(placed.invalid("rewrite: пустая замена"));
    }
    // nginx сам считает rewrite на абсолютный URL внешним redirect (302),
    // даже если флаг last|break не указан.
    let auto_redirect = replacement.starts_with("http://")
        || replacement.starts_with("https://")
        || replacement.starts_with("$scheme");
    let replacement = vars::parse_template(replacement, true, known)
        .map_err(|err| placed.invalid(format!("rewrite: {err}")))?;
    Ok(Op::Rewrite {
        pattern,
        replacement,
        flag,
        drop_args,
        auto_redirect,
    })
}

pub(super) fn rewrite_flag(text: &str, placed: &Placed) -> Result<RewriteFlag, ConfigError> {
    match text {
        "last" => Ok(RewriteFlag::Last),
        "break" => Ok(RewriteFlag::Break),
        "redirect" => Ok(RewriteFlag::Redirect),
        "permanent" => Ok(RewriteFlag::Permanent),
        _ => Err(placed.invalid("rewrite: флаг")),
    }
}

pub(super) fn parse_if(
    args: &[String],
    body: &[Stmt],
    placed: &Placed,
    known: &HashSet<String>,
    owners: &mut HashMap<String, &'static str>,
) -> Result<Op, ConfigError> {
    let cond = parse_cond(args, placed, known)?;
    let mut ops = Vec::new();
    for stmt in body {
        let placed = place_of(stmt);
        match stmt {
            Stmt::Dir { name, args, .. } if is_script_directive(name) => {
                ops.push(parse_script_dir(name, args, &placed, known, owners)?);
            }
            // nginx допускает внутри if только директивы rewrite-модуля:
            // set, rewrite, return, break. Вложенный if, add_header, root,
            // proxy_pass и т.п. — явная ошибка конфигурации.
            _ => {
                let name = match stmt {
                    Stmt::Dir { name, .. } | Stmt::Block { name, .. } => name.as_str(),
                };
                return Err(placed.invalid(format!(
                    "if: директива {name} есть в nginx, у нас пока нет (разрешены set, rewrite, return, break)"
                )));
            }
        }
    }
    Ok(Op::If { cond, body: ops })
}

/// Снять внешние скобки `if (...)`. Токенайзер конфига не отделяет `(`/`)`
/// от слов, поэтому скобки могут быть как отдельными аргументами, так и
/// приклеены к первому/последнему операнду. Снимаем ровно одну пару.
pub(super) fn cond_parts(args: &[String], placed: &Placed) -> Result<Vec<String>, ConfigError> {
    let mut parts = args.to_vec();
    let Some(first) = parts.first().cloned() else {
        return Err(placed.invalid("if: пустое условие"));
    };
    let Some(rest) = first.strip_prefix('(') else {
        return Err(placed.invalid("if: условие должно быть в скобках"));
    };
    if rest.is_empty() {
        parts.remove(0);
    } else {
        parts[0] = rest.to_string();
    }
    let Some(last) = parts.last_mut() else {
        return Err(placed.invalid("if: пустое условие"));
    };
    if last == ")" {
        parts.pop();
    } else if let Some(stripped) = last.strip_suffix(')') {
        let stripped = stripped.to_string();
        *last = stripped;
    } else {
        return Err(placed.invalid("if: не закрыта скобка условия"));
    }
    if parts.is_empty() {
        return Err(placed.invalid("if: пустое условие"));
    }
    Ok(parts)
}

pub(super) fn cond_variable(
    raw: &str,
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<String, ConfigError> {
    let Some(name) = raw.strip_prefix('$') else {
        return Err(placed.invalid("if: слева должна быть переменная $name"));
    };
    if name.is_empty()
        || !name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
        || !vars::var_known(name, known)
    {
        return Err(placed.invalid("if: эта переменная есть в nginx, у нас пока нет"));
    }
    Ok(name.to_string())
}

pub(super) fn cond_file_operator(text: &str) -> Option<(vars::FileTest, bool)> {
    let (negate, op) = match text.strip_prefix('!') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let op = match op {
        "-f" => vars::FileTest::File,
        "-d" => vars::FileTest::Dir,
        "-e" => vars::FileTest::Exists,
        "-x" => vars::FileTest::Exec,
        _ => return None,
    };
    Some((op, negate))
}

pub(super) fn parse_cond(
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<Cond, ConfigError> {
    let parts = cond_parts(args, placed)?;
    match parts.as_slice() {
        [one] => Ok(Cond::Truthy {
            name: cond_variable(one, placed, known)?,
        }),
        [op, operand] if cond_file_operator(op).is_some() => {
            let (op, negate) = cond_file_operator(op).expect("оператор проверен");
            let path = vars::parse_template(operand, true, known)
                .map_err(|err| placed.invalid(format!("if: {err}")))?;
            Ok(Cond::File { op, path, negate })
        }
        [op, _] if op.starts_with('-') || op.starts_with("!-") => {
            Err(placed.invalid(format!("if: неизвестный файловый оператор {op}")))
        }
        [left, op, right] => {
            let name = cond_variable(left, placed, known)?;
            match op.as_str() {
                "=" | "!=" => {
                    let value = vars::parse_template(right, true, known)
                        .map_err(|err| placed.invalid(format!("if: {err}")))?;
                    if op == "=" {
                        Ok(Cond::Eq { name, value })
                    } else {
                        Ok(Cond::Ne { name, value })
                    }
                }
                "~" | "~*" | "!~" | "!~*" => Ok(Cond::Re {
                    name,
                    pattern: vars::compile_pattern(right, op.ends_with('*'))
                        .map_err(|err| placed.invalid(format!("if: {err}")))?,
                    negate: op.starts_with('!'),
                }),
                _ => Err(placed.invalid(format!("if: неизвестный оператор {op}"))),
            }
        }
        _ => {
            Err(placed.invalid("if: условие должно быть $var, $var op value или -f/-d/-e/-x path"))
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum VarScope {
    Http,
    Stream,
}

impl VarScope {
    pub(super) fn parse_template(
        self,
        raw: &str,
        allow_captures: bool,
        known: &HashSet<String>,
    ) -> Result<vars::Template, String> {
        match self {
            Self::Http => vars::parse_template(raw, allow_captures, known),
            Self::Stream => vars::parse_stream_template(raw, allow_captures, known),
        }
    }

    pub(super) fn known(self, name: &str, known: &HashSet<String>) -> bool {
        match self {
            Self::Http => vars::var_known(name, known),
            Self::Stream => vars::stream_var_known(name, known),
        }
    }
}

pub(super) fn parse_map(
    args: &[String],
    body: &[Stmt],
    placed: &Placed,
    known: &HashSet<String>,
    scope: VarScope,
) -> Result<Map, ConfigError> {
    let [source, dest] = args else {
        return Err(placed.invalid("map: источник и переменная"));
    };
    let source = source_var(source, placed, known, scope)?;
    let dest = dest_var(dest, placed)?;
    let mut default = vars::Template::literal("");
    let mut saw_default = false;
    let mut exact: Vec<(String, vars::Template)> = Vec::new();
    let mut prefix_masks: Vec<MapPrefixMask> = Vec::new();
    let mut suffix_masks: Vec<(String, vars::Template)> = Vec::new();
    let mut regexes = Vec::new();
    let mut hostnames = false;
    let mut volatile = false;
    for stmt in body {
        let placed = place_of(stmt);
        let Stmt::Dir { name, args, .. } = stmt else {
            return Err(placed.invalid("map: неожиданный блок"));
        };
        // nginx различает специальные параметры по числу аргументов:
        // `hostnames`/`volatile` — ровно один токен, `default` — ровно два.
        // `hostnames x`/`volatile x` — обычные ключи, `hostnames` после
        // значений влияет только на последующие записи (как в nginx).
        if args.is_empty() && name == "hostnames" {
            hostnames = true;
            continue;
        }
        if args.is_empty() && name == "volatile" {
            volatile = true;
            continue;
        }
        if name == "default" && args.len() == 1 {
            if saw_default {
                return Err(placed.invalid("default повторяется"));
            }
            saw_default = true;
            default = map_value(args, &placed, known, scope)?;
            continue;
        }
        push_map_key(
            name,
            args,
            &placed,
            known,
            hostnames,
            scope,
            &mut exact,
            &mut prefix_masks,
            &mut suffix_masks,
            &mut regexes,
        )?;
    }
    Ok(Map {
        source,
        dest,
        default,
        exact,
        prefix_masks,
        suffix_masks,
        regexes,
        hostnames,
        volatile,
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn push_map_key(
    name: &str,
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
    hostnames: bool,
    scope: VarScope,
    exact: &mut Vec<(String, vars::Template)>,
    prefix_masks: &mut Vec<MapPrefixMask>,
    suffix_masks: &mut Vec<(String, vars::Template)>,
    regexes: &mut Vec<MapRegex>,
) -> Result<(), ConfigError> {
    let (pattern, ignore_case, value_args) = if let Some(pattern) = name.strip_prefix("~*") {
        if pattern.is_empty() {
            let [pattern, value] = args else {
                return Err(placed.invalid("map: значение"));
            };
            (pattern.as_str(), true, std::slice::from_ref(value))
        } else {
            (pattern, true, args)
        }
    } else if let Some(pattern) = name.strip_prefix('~') {
        if pattern.is_empty() {
            let [pattern, value] = args else {
                return Err(placed.invalid("map: значение"));
            };
            (pattern.as_str(), false, std::slice::from_ref(value))
        } else {
            (pattern, false, args)
        }
    } else {
        ("", false, args)
    };
    if !pattern.is_empty() {
        if value_args.len() != 1 {
            return Err(placed.invalid("map: значение"));
        }
        let value = scope
            .parse_template(&value_args[0], true, known)
            .map_err(|err| placed.invalid(format!("map: {err}")))?;
        let pattern = vars::compile_pattern(pattern, ignore_case)
            .map_err(|err| placed.invalid(format!("map: {err}")))?;
        regexes.push(MapRegex { pattern, value });
        return Ok(());
    }
    // nginx снимает один ведущий `\` с точного ключа (например `\default`
    // или `\hostnames`) уже после распознавания специальных параметров.
    let raw_key = name.strip_prefix('\\').unwrap_or(name);
    let key = raw_key.to_ascii_lowercase();
    let conflict = || placed.invalid(format!("map: конфликтующий параметр {raw_key}"));
    let invalid = || placed.invalid(format!("map: недопустимый hostname или маска {raw_key}"));
    if !hostnames {
        // Без `hostnames` `*` — обычный символ точного ключа; сравнение
        // строк и так идёт без учёта регистра.
        if exact.iter().any(|(exists, _)| exists == &key)
            || prefix_masks
                .iter()
                .any(|mask| mask.apex && mask.domain == key)
        {
            return Err(conflict());
        }
        let value = map_value(args, placed, known, scope)?;
        exact.push((key, value));
        return Ok(());
    }
    if key.is_empty() || key.contains('\0') || key.contains("..") {
        return Err(invalid());
    }
    let wildcards = key.matches('*').count();
    if wildcards > 1 {
        return Err(invalid());
    }
    if let Some(domain) = key.strip_prefix("*.") {
        if domain.is_empty() || domain.contains('*') {
            return Err(invalid());
        }
        if prefix_masks.iter().any(|mask| mask.domain == domain) {
            return Err(conflict());
        }
        let value = map_value(args, placed, known, scope)?;
        prefix_masks.push(MapPrefixMask {
            domain: domain.to_string(),
            apex: false,
            value,
        });
        return Ok(());
    }
    if key.len() > 1 && key.starts_with('.') {
        let domain = &key[1..];
        if domain.is_empty() || domain.contains('*') {
            return Err(invalid());
        }
        // `.example.com` в nginx — сокращение для `example.com` +
        // `*.example.com`, поэтому конфликтует и с точным apex-ключом.
        if exact.iter().any(|(exists, _)| exists == domain)
            || prefix_masks.iter().any(|mask| mask.domain == domain)
        {
            return Err(conflict());
        }
        let value = map_value(args, placed, known, scope)?;
        prefix_masks.push(MapPrefixMask {
            domain: domain.to_string(),
            apex: true,
            value,
        });
        return Ok(());
    }
    if let Some(domain) = key.strip_suffix(".*") {
        if domain.is_empty() || domain.contains('*') {
            return Err(invalid());
        }
        if suffix_masks.iter().any(|(exists, _)| exists == domain) {
            return Err(conflict());
        }
        let value = map_value(args, placed, known, scope)?;
        suffix_masks.push((domain.to_string(), value));
        return Ok(());
    }
    if wildcards != 0 {
        return Err(invalid());
    }
    if exact.iter().any(|(exists, _)| exists == &key)
        || prefix_masks
            .iter()
            .any(|mask| mask.apex && mask.domain == key)
    {
        return Err(conflict());
    }
    let value = map_value(args, placed, known, scope)?;
    exact.push((key, value));
    Ok(())
}

pub(super) fn map_value(
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
    scope: VarScope,
) -> Result<vars::Template, ConfigError> {
    let [value] = args else {
        return Err(placed.invalid("map: значение"));
    };
    scope
        .parse_template(value, true, known)
        .map_err(|err| placed.invalid(format!("map: {err}")))
}

pub(super) fn parse_geo(
    args: &[String],
    body: &[Stmt],
    placed: &Placed,
    known: &HashSet<String>,
    scope: VarScope,
) -> Result<Geo, ConfigError> {
    let (source, dest) = match args {
        [dest] => ("$remote_addr".to_string(), dest.as_str()),
        [source, dest] => (source.clone(), dest.as_str()),
        _ => return Err(placed.invalid("geo: переменная")),
    };
    let source = source_var(&source, placed, known, scope)?;
    let dest = dest_var(dest, placed)?;
    let mut default = vars::Template::literal("");
    let mut rules: Vec<(crate::access::Net, vars::Template)> = Vec::new();
    let mut ranges: Vec<GeoRange> = Vec::new();
    let mut ranges_mode = false;
    // В nginx `ranges` обязан идти до первой записи CIDR/default режима:
    // те создают radix tree, после чего `ranges` уже не переключить.
    let mut cidr_seen = false;
    let mut volatile = false;
    let mut proxies = Vec::new();
    let mut proxy_recursive = false;
    let mut proxy_recursive_seen = false;
    for stmt in body {
        let placed = place_of(stmt);
        let Stmt::Dir { name, args, .. } = stmt else {
            return Err(placed.invalid("geo: неожиданный блок"));
        };
        if args.is_empty() && name == "ranges" {
            if !ranges_mode && cidr_seen {
                return Err(placed.invalid("geo: ranges должен быть первой директивой в блоке"));
            }
            ranges_mode = true;
            continue;
        }
        if args.is_empty() && name == "volatile" {
            volatile = true;
            continue;
        }
        if name == "proxy_recursive" {
            if scope != VarScope::Http {
                return Err(placed.invalid("geo: proxy_recursive только в http"));
            }
            if proxy_recursive_seen {
                return Err(placed.invalid("geo: proxy_recursive повторяется"));
            }
            proxy_recursive = on_off(args, &placed, "proxy_recursive")?;
            proxy_recursive_seen = true;
            continue;
        }
        if name == "proxy" {
            if scope != VarScope::Http {
                return Err(placed.invalid("geo: proxy только в http"));
            }
            let text = one_string(args, &placed)?;
            let net =
                crate::access::parse_net(&text).map_err(|_| placed.invalid("geo: proxy адрес"))?;
            proxies.push(net);
            continue;
        }
        if name == "delete" {
            let text = one_string(args, &placed)?;
            if ranges_mode {
                let (start, end) =
                    parse_geo_range(&text).map_err(|_| placed.invalid("geo: диапазон"))?;
                let before = ranges.len();
                ranges.retain(|range| range.start != start || range.end != end);
                if ranges.len() == before {
                    return Err(placed.invalid("geo: delete: сеть не задана"));
                }
            } else {
                let net = parse_geo_net(&text).map_err(|_| placed.invalid("geo: адрес"))?;
                let before = rules.len();
                rules.retain(|(have, _)| have != &net);
                if rules.len() == before {
                    return Err(placed.invalid("geo: delete: сеть не задана"));
                }
            }
            continue;
        }
        if name == "include" {
            // Парсер раскрывает include до вызова parse_geo; ветка остаётся
            // защитой на случай ручной сборки Stmt.
            return Err(placed.invalid("geo: include не раскрыт"));
        }
        if name == "default" && args.len() == 1 {
            let value = plain_value(args, &placed, known, "geo", scope)?;
            default = value;
            if !ranges_mode {
                cidr_seen = true;
                // В CIDR-режиме `default` вставляет /0 в оба дерева. Более
                // поздний default перекрывает ранее заданные /0, как и в
                // nginx (повторное вставление заменяет значение).
                rules.retain(|(net, _)| match net {
                    crate::access::Net::V4 { prefix, .. } => *prefix != 0,
                    crate::access::Net::V6 { prefix, .. } => *prefix != 0,
                });
            }
            continue;
        }
        if ranges_mode {
            let (start, end) =
                parse_geo_range(name).map_err(|_| placed.invalid("geo: диапазон"))?;
            let value = plain_value(args, &placed, known, "geo", scope)?;
            add_geo_range(&mut ranges, start, end, value).map_err(|_| {
                placed.invalid("geo: диапазон пересекается с уже заданным диапазоном")
            })?;
        } else {
            let net = parse_geo_net(name).map_err(|_| placed.invalid("geo: адрес"))?;
            let value = plain_value(args, &placed, known, "geo", scope)?;
            cidr_seen = true;
            rules.push((net, value));
        }
    }
    Ok(Geo {
        source,
        dest,
        default,
        rules,
        ranges,
        ranges_mode,
        volatile,
        proxies,
        proxy_recursive,
    })
}

pub(super) fn parse_geo_net(text: &str) -> Result<crate::access::Net, ()> {
    if text.contains('-') {
        return Err(());
    }
    if let Some((ip, prefix)) = text.split_once('/') {
        let prefix: u8 = prefix.parse().map_err(|_| ())?;
        let ip: IpAddr = ip.parse().map_err(|_| ())?;
        return match ip {
            IpAddr::V4(addr) if prefix <= 32 => Ok(crate::access::Net::V4 { addr, prefix }),
            IpAddr::V6(addr) if prefix <= 128 => Ok(crate::access::Net::V6 { addr, prefix }),
            _ => Err(()),
        };
    }
    let ip: IpAddr = text.parse().map_err(|_| ())?;
    match ip {
        IpAddr::V4(addr) => Ok(crate::access::Net::V4 { addr, prefix: 32 }),
        IpAddr::V6(addr) => Ok(crate::access::Net::V6 { addr, prefix: 128 }),
    }
}

pub(super) fn parse_geo_range(text: &str) -> Result<(Ipv4Addr, Ipv4Addr), ()> {
    let (start, end) = text.split_once('-').ok_or(())?;
    let start: Ipv4Addr = start.parse().map_err(|_| ())?;
    let end: Ipv4Addr = end.parse().map_err(|_| ())?;
    if u32::from(start) > u32::from(end) {
        return Err(());
    }
    Ok((start, end))
}

/// Добавить диапазон с семантикой `ngx_http_geo_add_range`: новый диапазон
/// либо не пересекается с существующими, либо целиком лежит в одном из них.
/// В последнем случае он вытесняет старое значение только внутри себя
/// (старый диапазон делится на левую/правую части). Идентичный диапазон
/// заменяет значение (последний выигрывает). Частичное пересечение и
/// диапазон, накрывающий существующий, — ошибка.
pub(super) fn add_geo_range(
    ranges: &mut Vec<GeoRange>,
    start: Ipv4Addr,
    end: Ipv4Addr,
    value: vars::Template,
) -> Result<(), ()> {
    let s = u32::from(start);
    let e = u32::from(end);
    let mut overlaps = ranges
        .iter()
        .enumerate()
        .filter(|(_, range)| u32::from(range.end) >= s && u32::from(range.start) <= e)
        .map(|(index, _)| index);
    let Some(first) = overlaps.next() else {
        let at = ranges.partition_point(|range| u32::from(range.start) < s);
        ranges.insert(at, GeoRange { start, end, value });
        return Ok(());
    };
    if overlaps.next().is_some() {
        return Err(());
    }
    let range = &ranges[first];
    let old_start = u32::from(range.start);
    let old_end = u32::from(range.end);
    if old_start > s || e > old_end {
        return Err(());
    }
    let old_value = range.value.clone();
    ranges.remove(first);
    let mut replacement = Vec::with_capacity(3);
    if old_start < s {
        replacement.push(GeoRange {
            start: Ipv4Addr::from(old_start),
            end: Ipv4Addr::from(s - 1),
            value: old_value.clone(),
        });
    }
    replacement.push(GeoRange { start, end, value });
    if e < old_end {
        replacement.push(GeoRange {
            start: Ipv4Addr::from(e + 1),
            end: Ipv4Addr::from(old_end),
            value: old_value,
        });
    }
    ranges.splice(first..first, replacement);
    Ok(())
}

pub(super) fn parse_split(
    args: &[String],
    body: &[Stmt],
    placed: &Placed,
    known: &HashSet<String>,
    scope: VarScope,
) -> Result<Split, ConfigError> {
    let [key, dest] = args else {
        return Err(placed.invalid("split_clients: строка и переменная"));
    };
    if key.bytes().any(|byte| matches!(byte, b'\r' | b'\n' | 0)) {
        return Err(placed.invalid("split_clients: перевод строки"));
    }
    let key = scope
        .parse_template(key, false, known)
        .map_err(|err| placed.invalid(format!("split_clients: {err}")))?;
    let dest = dest_var(dest, placed)?;
    let mut arms = Vec::new();
    let mut sum = 0u32;
    let mut starred = false;
    for stmt in body {
        let placed = place_of(stmt);
        let Stmt::Dir { name, args, .. } = stmt else {
            return Err(placed.invalid("split_clients есть в nginx, у нас пока нет"));
        };
        if starred {
            return Err(placed.invalid("split_clients: *"));
        }
        let value = plain_value(args, &placed, known, "split_clients", scope)?;
        if name == "*" {
            starred = true;
            arms.push(SplitArm { share: None, value });
            continue;
        }
        let share =
            vars::parse_share(name).map_err(|_| placed.invalid("split_clients: процент"))?;
        sum = sum.saturating_add(share);
        if sum > 10_000 {
            return Err(placed.invalid("split_clients: процент"));
        }
        arms.push(SplitArm {
            share: Some(share),
            value,
        });
    }
    if !starred && sum != 10_000 {
        return Err(placed.invalid("split_clients: процент"));
    }
    if arms.is_empty() {
        return Err(placed.invalid("split_clients пуст"));
    }
    Ok(Split { key, dest, arms })
}

pub(super) fn plain_value(
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
    what: &str,
    scope: VarScope,
) -> Result<vars::Template, ConfigError> {
    let [value] = args else {
        return Err(placed.invalid(format!("{what}: значение")));
    };
    scope
        .parse_template(value, false, known)
        .map_err(|err| placed.invalid(format!("{what}: {err}")))
}

pub(super) fn source_var(
    raw: &str,
    placed: &Placed,
    known: &HashSet<String>,
    scope: VarScope,
) -> Result<String, ConfigError> {
    let Some(name) = raw.strip_prefix('$') else {
        return Err(placed.invalid("источник: есть в nginx, у нас пока нет"));
    };
    if !scope.known(name, known) || name.is_empty() {
        return Err(placed.invalid(format!("${name}: есть в nginx, у нас пока нет")));
    }
    Ok(name.to_string())
}

pub(super) fn dest_var(raw: &str, placed: &Placed) -> Result<String, ConfigError> {
    vars::def_name(raw).ok_or_else(|| placed.invalid("переменная"))
}
