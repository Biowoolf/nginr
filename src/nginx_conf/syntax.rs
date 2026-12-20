use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crate::config::ConfigError;

pub(super) const MAX_FILE_BYTES: u64 = 1024 * 1024;
pub(super) const MAX_INCLUDE_DEPTH: usize = 16;

pub(super) fn read_file(
    path: &Path,
    prefix: &Path,
    stack: &mut HashSet<PathBuf>,
    depth: usize,
) -> Result<Vec<Stmt>, ConfigError> {
    if depth > MAX_INCLUDE_DEPTH {
        return Err(ConfigError::Invalid(format!(
            "include глубже {MAX_INCLUDE_DEPTH}: {}",
            path.display()
        )));
    }
    let meta = std::fs::metadata(path).map_err(|source| ConfigError::Read {
        path: path.display().to_string(),
        source,
    })?;
    if meta.len() > MAX_FILE_BYTES {
        return Err(ConfigError::Invalid(format!(
            "файл конфига больше {MAX_FILE_BYTES} байт: {}",
            path.display()
        )));
    }
    let canon = std::fs::canonicalize(path).map_err(|source| ConfigError::Read {
        path: path.display().to_string(),
        source,
    })?;
    if !stack.insert(canon.clone()) {
        return Err(ConfigError::Invalid(format!(
            "include зациклен ({})",
            path.display()
        )));
    }
    let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
        path: path.display().to_string(),
        source,
    })?;
    let stmts = parse_source(path, &text, prefix, stack, depth)?;
    stack.remove(&canon);
    Ok(stmts)
}

pub(super) fn parse_source(
    file: &Path,
    text: &str,
    prefix: &Path,
    stack: &mut HashSet<PathBuf>,
    depth: usize,
) -> Result<Vec<Stmt>, ConfigError> {
    let mut parser = Parser {
        file,
        prefix,
        text,
        index: 0,
        line: 1,
        stack,
        depth,
    };
    if text.starts_with('\u{feff}') {
        parser.index = '\u{feff}'.len_utf8();
    }
    let mut stmts = Vec::new();
    loop {
        parser.skip()?;
        if parser.eof() {
            break;
        }
        stmts.extend(parser.statement()?);
    }
    Ok(stmts)
}

pub(super) struct Parser<'a> {
    file: &'a Path,
    /// Каталог верхнего конфига (в nginx этому соответствует префикс
    /// конфигурации). Относительные `include` ищутся здесь.
    prefix: &'a Path,
    text: &'a str,
    index: usize,
    line: usize,
    stack: &'a mut HashSet<PathBuf>,
    depth: usize,
}

pub(super) enum Stmt {
    Dir {
        name: String,
        args: Vec<String>,
        file: String,
        line: usize,
    },
    Block {
        name: String,
        args: Vec<String>,
        body: Vec<Stmt>,
        file: String,
        line: usize,
    },
}

impl Parser<'_> {
    fn eof(&self) -> bool {
        self.index >= self.text.len()
    }

    fn rest(&self) -> &str {
        &self.text[self.index..]
    }

    fn skip(&mut self) -> Result<(), ConfigError> {
        loop {
            let rest = self.rest();
            if rest.is_empty() {
                return Ok(());
            }
            let ch = rest.chars().next().unwrap();
            if ch == '\n' {
                self.line += 1;
                self.index += ch.len_utf8();
                continue;
            }
            if ch.is_whitespace() {
                self.index += ch.len_utf8();
                continue;
            }
            if ch == '#' {
                if let Some(end) = rest.find('\n') {
                    self.index += end;
                } else {
                    self.index = self.text.len();
                }
                continue;
            }
            return Ok(());
        }
    }

    fn eat(&mut self, expected: char) -> bool {
        let rest = self.rest();
        if rest.starts_with(expected) {
            self.index += expected.len_utf8();
            if expected == '\n' {
                self.line += 1;
            }
            true
        } else {
            false
        }
    }

    fn statement(&mut self) -> Result<Vec<Stmt>, ConfigError> {
        let line = self.line;
        let file = self.file.display().to_string();
        let name = self.word()?;
        let mut args = Vec::new();
        loop {
            self.skip()?;
            if self.eof() {
                return Err(self.syntax(line, "ожидался ';'"));
            }
            if self.eat(';') {
                if name == "include" {
                    return self.include(&args, line);
                }
                return Ok(vec![Stmt::Dir {
                    name,
                    args,
                    file,
                    line,
                }]);
            }
            if self.eat('{') {
                let body = self.block(line)?;
                return Ok(vec![Stmt::Block {
                    name,
                    args,
                    body,
                    file,
                    line,
                }]);
            }
            args.push(self.word()?);
        }
    }

    fn block(&mut self, open_line: usize) -> Result<Vec<Stmt>, ConfigError> {
        let mut body = Vec::new();
        loop {
            self.skip()?;
            if self.eof() {
                return Err(self.syntax(open_line, "блок не закрыт"));
            }
            if self.eat('}') {
                return Ok(body);
            }
            body.extend(self.statement()?);
        }
    }

    fn include(&mut self, args: &[String], line: usize) -> Result<Vec<Stmt>, ConfigError> {
        let [spec] = args else {
            return Err(self.fail(line, "include: нужен один путь"));
        };
        let mut out = Vec::new();
        for path in
            expand_include(self.file, self.prefix, spec).map_err(|err| self.reline(line, err))?
        {
            out.extend(read_file(&path, self.prefix, self.stack, self.depth + 1)?);
        }
        Ok(out)
    }

    fn word(&mut self) -> Result<String, ConfigError> {
        self.skip()?;
        let line = self.line;
        let rest = self.rest();
        if rest.is_empty() {
            return Err(self.syntax(line, "ожидалось слово"));
        }
        let ch = rest.chars().next().unwrap();
        if ch == '"' {
            self.index += 1;
            return self.quoted(line, true);
        }
        if ch == '\'' {
            self.index += 1;
            return self.quoted(line, false);
        }
        let mut end = 0;
        let mut cursor = 0;
        while cursor < rest.len() {
            let ch = rest[cursor..].chars().next().unwrap();
            if ch == '$' && rest[cursor + 1..].starts_with('{') {
                let Some(close) = rest[cursor + 2..].find('}') else {
                    return Err(self.syntax(line, "ожидалась '}'"));
                };
                cursor += 2 + close + 1;
                end = cursor;
                continue;
            }
            if ch.is_whitespace() || matches!(ch, ';' | '{' | '}' | '#' | '"' | '\'') {
                break;
            }
            cursor += ch.len_utf8();
            end = cursor;
        }
        if end == 0 {
            return Err(self.syntax(line, "ожидалось слово"));
        }
        let word = rest[..end].to_string();
        self.index += end;
        Ok(word)
    }

    fn quoted(&mut self, line: usize, double: bool) -> Result<String, ConfigError> {
        let quote = if double { '"' } else { '\'' };
        let mut out = String::new();
        while !self.eof() {
            let ch = self.rest().chars().next().unwrap();
            self.index += ch.len_utf8();
            if ch == '\n' {
                self.line += 1;
            }
            if ch == quote {
                return Ok(out);
            }
            if double && ch == '\\' {
                let Some(esc) = self.rest().chars().next() else {
                    return Err(self.syntax(line, "оборванное экранирование"));
                };
                self.index += esc.len_utf8();
                if esc == '\n' {
                    self.line += 1;
                }
                let decoded = match esc {
                    '\\' => '\\',
                    '"' => '"',
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    '$' => '$',
                    '\'' => '\'',
                    _ => return Err(self.syntax(line, "неизвестное экранирование")),
                };
                out.push(decoded);
                continue;
            }
            out.push(ch);
        }
        Err(self.syntax(line, "строка не закрыта"))
    }

    fn syntax(&self, line: usize, message: &str) -> ConfigError {
        ConfigError::Parse(format!("{}:{line}: {message}", self.file.display()))
    }

    fn fail(&self, line: usize, message: &str) -> ConfigError {
        ConfigError::Invalid(format!("{}:{line}: {message}", self.file.display()))
    }

    fn reline(&self, line: usize, err: ConfigError) -> ConfigError {
        match err {
            ConfigError::Invalid(message) | ConfigError::Parse(message) => {
                ConfigError::Invalid(format!("{}:{line}: {message}", self.file.display()))
            }
            other => other,
        }
    }
}

pub(super) fn expand_include(
    current: &Path,
    prefix: &Path,
    spec: &str,
) -> Result<Vec<PathBuf>, ConfigError> {
    let raw = Path::new(spec);
    if raw.is_absolute() {
        return expand_include_path(raw.to_path_buf(), spec);
    }
    // nginx resolves a relative `include` against the configuration prefix
    // (in nginr: the directory of the top-level config). Notably a Debian
    // `snippets/fastcgi-php.conf` ending in `include fastcgi.conf;` refers to
    // `<prefix>/fastcgi.conf`, not `<prefix>/snippets/fastcgi.conf`.
    let main = prefix.join(raw);
    match expand_include_path(main, spec) {
        Ok(paths) => Ok(paths),
        Err(main_err) => {
            // Legacy compatibility: nested relative includes (for example
            // `include ../common/headers.conf;` in a conf.d fragment) used to
            // resolve against the including file. Only fall back when the
            // prefix-relative candidate has no matches at all; existing files
            // under the prefix always win and the two locations are never
            // merged into one include.
            let base = current.parent().unwrap_or_else(|| Path::new("."));
            let local = expand_include_path(base.join(raw), spec);
            local.map_err(|_| main_err)
        }
    }
}

pub(super) fn expand_include_path(path: PathBuf, spec: &str) -> Result<Vec<PathBuf>, ConfigError> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| ConfigError::Invalid(format!("include: путь {spec}")))?;
    if !name.contains('*') && !name.contains('?') {
        // Match the error produced by read_file for a missing file; this also
        // lets expand_include tell "not found" from a matched include.
        std::fs::metadata(&path).map_err(|source| ConfigError::Read {
            path: path.display().to_string(),
            source,
        })?;
        return Ok(vec![path]);
    }
    if spec.matches(['*', '?']).count() != name.matches(['*', '?']).count() {
        return Err(ConfigError::Invalid(format!(
            "include: маска только в имени файла ({spec})"
        )));
    }
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let mut matched = Vec::new();
    let entries = std::fs::read_dir(dir).map_err(|source| ConfigError::Read {
        path: dir.display().to_string(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| ConfigError::Read {
            path: dir.display().to_string(),
            source,
        })?;
        let entry_name = entry.file_name();
        let Some(entry_name) = entry_name.to_str() else {
            continue;
        };
        if glob_match(name, entry_name) && entry.path().is_file() {
            matched.push(entry.path());
        }
    }
    matched.sort();
    if matched.is_empty() {
        return Err(ConfigError::Invalid(format!(
            "include ничего не нашёл ({spec})"
        )));
    }
    Ok(matched)
}

fn glob_match(pattern: &str, name: &str) -> bool {
    fn rec(pattern: &[u8], name: &[u8]) -> bool {
        let mut p = 0;
        let mut n = 0;
        while p < pattern.len() {
            match pattern[p] {
                b'?' => {
                    if n >= name.len() {
                        return false;
                    }
                    p += 1;
                    n += 1;
                }
                b'*' => {
                    if rec(&pattern[p + 1..], &name[n..]) {
                        return true;
                    }
                    if n >= name.len() {
                        return false;
                    }
                    n += 1;
                }
                other => {
                    if name.get(n) != Some(&other) {
                        return false;
                    }
                    p += 1;
                    n += 1;
                }
            }
        }
        n == name.len()
    }
    rec(pattern.as_bytes(), name.as_bytes())
}

#[derive(Clone)]
pub(super) struct Placed {
    pub(super) file: String,
    pub(super) line: usize,
}

impl Placed {
    pub(super) fn invalid(&self, message: impl AsRef<str>) -> ConfigError {
        ConfigError::Invalid(format!("{}:{}: {}", self.file, self.line, message.as_ref()))
    }
}

pub(super) fn place_of(stmt: &Stmt) -> Placed {
    match stmt {
        Stmt::Dir { file, line, .. } | Stmt::Block { file, line, .. } => Placed {
            file: file.clone(),
            line: *line,
        },
    }
}

impl Placed {
    pub(super) fn wrap(&self, err: ConfigError) -> ConfigError {
        match err {
            ConfigError::Invalid(message) => self.invalid(message),
            other => other,
        }
    }
}
