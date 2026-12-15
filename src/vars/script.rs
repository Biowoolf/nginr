//! Исполнение скриптов `rewrite`/`if`/`return`/`set`/`add_header`: модель
//! операций, условия, переходы и проверка переписанных путей.

use crate::extra::SecureLink;

use super::helpers::percent_decode;
use super::log::sanitize_log_path;
use super::runtime::Req;
use super::template::Template;
use super::MAX_URI;

#[derive(Debug, Clone)]
pub struct ReturnTo {
    pub status: u16,
    pub text: Template,
    /// Тело ответа. Иначе `text` — значение заголовка Location.
    pub body: bool,
}

#[derive(Debug, Clone)]
pub struct HeaderAdd {
    pub name: String,
    pub value: Template,
    pub always: bool,
}

#[derive(Debug, Clone)]
pub enum Op {
    Set {
        name: String,
        value: Template,
    },
    Rewrite {
        pattern: regex::Regex,
        replacement: Template,
        flag: RewriteFlag,
        /// Литеральный `?` в конце replacement: старые аргументы не
        /// дописываются (nginx снимает этот `?` при разборе конфига).
        drop_args: bool,
        /// replacement начинается с `http://`, `https://` или `$scheme`:
        /// nginx сам превращает такой rewrite в 302 без флага.
        auto_redirect: bool,
    },
    Return(ReturnTo),
    Break,
    AddHeader(HeaderAdd),
    /// Внутренняя установка политики secure_link для серверной фазы rewrite;
    /// в конфиге не разбирается, добавляется при сборке Site.
    SetSecureLink(SecureLink),
    If {
        cond: Cond,
        body: Vec<Op>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RewriteFlag {
    Last,
    Break,
    Redirect,
    Permanent,
}

#[derive(Debug, Clone)]
pub enum Cond {
    Eq {
        name: String,
        value: Template,
    },
    Ne {
        name: String,
        value: Template,
    },
    Re {
        name: String,
        pattern: regex::Regex,
        negate: bool,
    },
    /// Условие-истинность `if ($var)`: значение не пустое и не "0".
    Truthy {
        name: String,
    },
    /// Файловые проверки `-f/-d/-e/-x` и их отрицания `!-f/...`.
    File {
        op: FileTest,
        path: Template,
        negate: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileTest {
    File,
    Dir,
    Exists,
    Exec,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    Fallthrough,
    Break,
    Last,
    Redirect { status: u16 },
    Body { status: u16 },
    BadRequest,
}

pub fn run_ops(ops: &[Op], req: &mut Req<'_>, rewrite_log: bool) -> Effect {
    for op in ops {
        match op {
            Op::SetSecureLink(policy) => req.set_secure(Some(policy.clone())),
            Op::Set { name, value } => {
                let Ok(text) = req.expand(value) else {
                    return Effect::BadRequest;
                };
                req.assigned.insert(name.clone(), text.clone());
                if let Some(slot) = req.auth_captured.get_mut(name) {
                    *slot = text;
                }
            }
            Op::Break => return Effect::Break,
            Op::AddHeader(header) => req.extra.push(header.clone()),
            Op::Return(target) => return finish_return(target, req),
            Op::If { cond, body } => {
                let holds = match cond_holds(cond, req) {
                    Ok(holds) => holds,
                    Err(()) => return Effect::BadRequest,
                };
                if holds {
                    let effect = run_ops(body, req, rewrite_log);
                    if effect != Effect::Fallthrough {
                        return effect;
                    }
                }
            }
            Op::Rewrite {
                pattern,
                replacement,
                flag,
                drop_args,
                auto_redirect,
            } => {
                let Some(caps) = pattern.captures(&req.uri) else {
                    if rewrite_log {
                        let pattern = sanitize_log_path(pattern.as_str());
                        let uri = sanitize_log_path(&req.uri);
                        tracing::debug!(
                            target: "rewrite",
                            "rewrite \"{pattern}\" does not match \"{uri}\""
                        );
                    }
                    clear_captures(&mut req.captures);
                    continue;
                };
                write_captures(&mut req.captures, &caps);
                let Ok(raw) = req.expand(replacement) else {
                    return Effect::BadRequest;
                };
                let redirect = *auto_redirect
                    || matches!(flag, RewriteFlag::Redirect | RewriteFlag::Permanent);
                if rewrite_log {
                    // В лог уходит только путь: query-строка исходного
                    // запроса отрезается, а значения не-безопасных
                    // переменных в цели заменяются заглушкой, чтобы не
                    // утекали токены/заголовки/параметры.
                    let from = sanitize_log_path(&req.uri);
                    let to = req.expand_for_log(replacement);
                    let kind = if redirect {
                        if *flag == RewriteFlag::Permanent {
                            "permanent"
                        } else {
                            "redirect"
                        }
                    } else if *flag == RewriteFlag::Break {
                        "break"
                    } else {
                        "last"
                    };
                    tracing::debug!(
                        target: "rewrite",
                        "rewrite \"{from}\" -> \"{to}\" ({kind})"
                    );
                }
                if redirect {
                    let status = if *flag == RewriteFlag::Permanent {
                        301
                    } else {
                        302
                    };
                    let Some(location) = redirect_target(&raw, &req.args, *drop_args) else {
                        return Effect::BadRequest;
                    };
                    return finish_redirect(status, &location, req);
                }
                let Ok((uri, args)) = accept_rewritten(&raw, &req.args, *drop_args) else {
                    return Effect::BadRequest;
                };
                req.uri = uri;
                req.args = args;
                // Как ngx_http_script_regex_end_code: любая подмена URI
                // (last или break) делает запрос внутренним. Маркер не
                // зависит от заголовков/метода и не может быть подделан.
                req.internal_request = true;
                return if *flag == RewriteFlag::Last {
                    Effect::Last
                } else {
                    Effect::Break
                };
            }
        }
    }
    Effect::Fallthrough
}

fn finish_return(target: &ReturnTo, req: &mut Req<'_>) -> Effect {
    let Ok(text) = req.expand(&target.text) else {
        return Effect::BadRequest;
    };
    if target.body {
        req.body_text = text;
        return Effect::Body {
            status: target.status,
        };
    }
    if target.text.mentions("host") && !host_token(&req.host) {
        return Effect::BadRequest;
    }
    finish_redirect(target.status, &text, req)
}

fn host_token(host: &str) -> bool {
    !host.is_empty()
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':'))
}

fn finish_redirect(status: u16, location: &str, req: &mut Req<'_>) -> Effect {
    if location
        .bytes()
        .any(|byte| matches!(byte, b'\r' | b'\n' | 0))
        || hyper::header::HeaderValue::from_str(location).is_err()
    {
        return Effect::BadRequest;
    }
    req.redirect_location = location.to_string();
    Effect::Redirect { status }
}

pub(super) fn cond_holds(cond: &Cond, req: &mut Req<'_>) -> Result<bool, ()> {
    Ok(match cond {
        Cond::Eq { name, value } => {
            let right = req.expand(value)?;
            req.get(name) == right
        }
        Cond::Ne { name, value } => {
            let right = req.expand(value)?;
            req.get(name) != right
        }
        Cond::Re {
            name,
            pattern,
            negate,
        } => {
            let value = req.get(name);
            let hit = if let Some(caps) = pattern.captures(&value) {
                // nginx сохраняет захваты успешного regex-условия; в теле
                // `if` они доступны как `$1..$9` (set/return/rewrite).
                write_captures(&mut req.captures, &caps);
                true
            } else {
                clear_captures(&mut req.captures);
                false
            };
            hit != *negate
        }
        Cond::Truthy { name } => {
            let value = req.get(name);
            !value.is_empty() && value != "0"
        }
        Cond::File { op, path, negate } => {
            let path = req.expand(path)?;
            file_test(*op, &path) != *negate
        }
    })
}

fn file_test(op: FileTest, path: &str) -> bool {
    if path.is_empty() || path.contains('\0') {
        return false;
    }
    match op {
        FileTest::File => std::fs::metadata(path)
            .map(|meta| meta.is_file())
            .unwrap_or(false),
        FileTest::Dir => std::fs::metadata(path)
            .map(|meta| meta.is_dir())
            .unwrap_or(false),
        // -e истинно и для висячей символической ссылки: nginx проверяет
        // is_file || is_dir || is_link.
        FileTest::Exists => {
            std::fs::metadata(path).is_ok() || std::fs::symlink_metadata(path).is_ok()
        }
        FileTest::Exec => std::fs::metadata(path)
            .map(|meta| is_executable(&meta, path))
            .unwrap_or(false),
    }
}

#[cfg(unix)]
fn is_executable(meta: &std::fs::Metadata, _path: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o111 != 0
}

#[cfg(windows)]
fn is_executable(meta: &std::fs::Metadata, path: &str) -> bool {
    if !meta.is_file() {
        return false;
    }
    let extension = std::path::Path::new(path)
        .extension()
        .and_then(|ext| ext.to_str())
        .map(str::to_ascii_lowercase);
    matches!(extension.as_deref(), Some("exe" | "com" | "bat" | "cmd"))
}

#[cfg(not(any(unix, windows)))]
fn is_executable(meta: &std::fs::Metadata, _path: &str) -> bool {
    meta.is_file()
}

fn clear_captures(slots: &mut [String; 9]) {
    for slot in slots {
        slot.clear();
    }
}

pub(super) fn write_captures(slots: &mut [String; 9], caps: &regex::Captures<'_>) {
    for (index, slot) in slots.iter_mut().enumerate() {
        *slot = caps
            .get(index + 1)
            .map(|item| item.as_str().to_string())
            .unwrap_or_default();
    }
}

pub fn accept_rewritten(
    raw: &str,
    old_args: &str,
    drop_args: bool,
) -> Result<(String, String), ()> {
    if raw.len() > MAX_URI || raw.bytes().any(|byte| matches!(byte, b'\r' | b'\n' | 0)) {
        return Err(());
    }
    let (path, args) = match raw.split_once('?') {
        Some((path, new_args)) => {
            let mut args = String::from(new_args);
            if !drop_args && !old_args.is_empty() {
                args.push('&');
                args.push_str(old_args);
            }
            (path, args)
        }
        None => (
            raw,
            if drop_args {
                String::new()
            } else {
                old_args.to_string()
            },
        ),
    };
    if path.is_empty() || !path.starts_with('/') || args.len() > MAX_URI {
        return Err(());
    }
    let decoded = percent_decode(path)?;
    if decoded.as_bytes().contains(&0) || !decoded.starts_with('/') || decoded.len() > MAX_URI {
        return Err(());
    }
    for comp in decoded.split(['/', '\\']) {
        if comp == ".." || comp.contains([':', '\0']) {
            return Err(());
        }
    }
    Ok((decoded, args.to_string()))
}

/// Location для `rewrite ... redirect|permanent` (и авто-redirect на
/// абсолютный URL). nginx не разбирает query у внешнего redirect: `?`
/// остаётся частью URL, а старые аргументы дописываются через `?` или `&`.
pub fn redirect_target(raw: &str, old_args: &str, drop_args: bool) -> Option<String> {
    if raw.len() > MAX_URI || raw.bytes().any(|byte| matches!(byte, b'\r' | b'\n' | 0)) {
        return None;
    }
    let mut location = raw.to_string();
    if !drop_args && !old_args.is_empty() {
        location.push(if location.contains('?') { '&' } else { '?' });
        location.push_str(old_args);
    }
    if location.len() > MAX_URI {
        return None;
    }
    Some(location)
}
