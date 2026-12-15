//! Значение `return` в stream-сервере. Шаблон разбирается здесь, а не в
//! `vars.rs`: у stream-сессии нет HTTP-запроса, поэтому набор переменных
//! ограничен фактами текущего соединения.

use std::net::SocketAddr;

/// Разобранное значение `return`: литеральный текст и ссылки на переменные.
/// Подстановка всегда возвращает байты UTF-8 исходного текста и значений.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReturnText {
    pieces: Vec<Piece>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Piece {
    Text(String),
    Var(ReturnVar),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReturnVar {
    RemoteAddr,
    RemotePort,
    ServerAddr,
    ServerPort,
    ServerName,
    SslPrereadServerName,
}

/// Факты соединения, доступные шаблону `return`.
#[derive(Debug, Clone, Copy)]
pub struct ReturnContext<'a> {
    pub peer: SocketAddr,
    /// Локальный адрес принятого соединения. Для unix-сокета его нет.
    pub local: Option<SocketAddr>,
    /// Основное имя выбранного stream-сервера.
    pub server_name: &'a str,
    /// SNI, прочитанный `ssl_preread`; без него переменная пуста.
    pub sni: Option<&'a str>,
}

impl ReturnText {
    /// Разбирает один аргумент директивы `return`. В отличие от HTTP-return
    /// здесь нет кодов статуса и редиректов: аргумент — только текст шаблона.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let mut pieces = Vec::new();
        let mut rest = raw;
        let mut literal = String::new();
        while let Some(at) = rest.find('$') {
            literal.push_str(&rest[..at]);
            rest = &rest[at + 1..];
            let variable;
            if let Some(braced) = rest.strip_prefix('{') {
                let Some(end) = braced.find('}') else {
                    return Err("${...}: нет закрывающей }".into());
                };
                variable = &braced[..end];
                rest = &braced[end + 1..];
            } else {
                let end = rest
                    .char_indices()
                    .find(|(_, ch)| !name_char(*ch))
                    .map(|(index, _)| index)
                    .unwrap_or(rest.len());
                if end == 0 {
                    return Err("после $ нет имени переменной".into());
                }
                variable = &rest[..end];
                rest = &rest[end..];
            }
            let Some(var) = ReturnVar::lookup(variable) else {
                return Err(format!("неизвестная переменная ${variable}"));
            };
            if !literal.is_empty() {
                pieces.push(Piece::Text(std::mem::take(&mut literal)));
            }
            pieces.push(Piece::Var(var));
        }
        literal.push_str(rest);
        if !literal.is_empty() {
            pieces.push(Piece::Text(literal));
        }
        Ok(Self { pieces })
    }

    /// Раскрывает шаблон для одного соединения. Результат не разбирается
    /// повторно как конфигурация и не ограничивается строками/JSON.
    pub fn expand(&self, context: &ReturnContext<'_>) -> Vec<u8> {
        let mut out = Vec::new();
        for piece in &self.pieces {
            match piece {
                Piece::Text(text) => out.extend_from_slice(text.as_bytes()),
                Piece::Var(var) => match var {
                    ReturnVar::RemoteAddr => {
                        out.extend_from_slice(context.peer.ip().to_string().as_bytes())
                    }
                    ReturnVar::RemotePort => {
                        out.extend_from_slice(context.peer.port().to_string().as_bytes())
                    }
                    ReturnVar::ServerAddr => {
                        if let Some(local) = context.local {
                            out.extend_from_slice(local.ip().to_string().as_bytes());
                        }
                    }
                    ReturnVar::ServerPort => {
                        if let Some(local) = context.local {
                            out.extend_from_slice(local.port().to_string().as_bytes());
                        }
                    }
                    ReturnVar::ServerName => out.extend_from_slice(context.server_name.as_bytes()),
                    ReturnVar::SslPrereadServerName => {
                        if let Some(sni) = context.sni {
                            out.extend_from_slice(sni.as_bytes());
                        }
                    }
                },
            }
        }
        out
    }
}

impl ReturnVar {
    fn lookup(name: &str) -> Option<Self> {
        Some(match name {
            "remote_addr" => Self::RemoteAddr,
            "remote_port" => Self::RemotePort,
            "server_addr" => Self::ServerAddr,
            "server_port" => Self::ServerPort,
            "server_name" => Self::ServerName,
            "ssl_preread_server_name" => Self::SslPrereadServerName,
            _ => return None,
        })
    }
}

fn name_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}
