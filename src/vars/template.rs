//! Шаблоны значений: литералы, `$var`/`${var}` и захваты `$1..$9`.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template {
    pub(super) pieces: Vec<Piece>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Piece {
    Text(String),
    Var(String),
    Capture(u8),
}

impl Template {
    pub fn literal(text: impl Into<String>) -> Self {
        let text = text.into();
        if text.is_empty() {
            Self { pieces: Vec::new() }
        } else {
            Self {
                pieces: vec![Piece::Text(text)],
            }
        }
    }

    pub fn as_static(&self) -> Option<&str> {
        match self.pieces.as_slice() {
            [] => Some(""),
            [Piece::Text(text)] => Some(text.as_str()),
            _ => None,
        }
    }

    /// Вид ключа для `limit.key_kind`: ровно одиночные встроенные
    /// переменные адреса имеют прежний вид binary/text, любой другой
    /// шаблон (в том числе составной с этими переменными) — template.
    pub fn limit_key_kind(&self) -> &'static str {
        match self.pieces.as_slice() {
            [Piece::Var(name)] if name == "binary_remote_addr" => "binary",
            [Piece::Var(name)] if name == "remote_addr" => "text",
            _ => "template",
        }
    }

    /// Черновик адреса для `return` с перенаправлением: переменные заменены заглушками.
    pub fn mentions(&self, name: &str) -> bool {
        self.pieces
            .iter()
            .any(|piece| matches!(piece, Piece::Var(var) if var == name))
    }

    /// Есть ли в шаблоне переменная с данным префиксом (например `otel_`).
    pub fn mentions_prefix(&self, prefix: &str) -> bool {
        self.pieces
            .iter()
            .any(|piece| matches!(piece, Piece::Var(var) if var.starts_with(prefix)))
    }

    pub fn redirect_shape_ok(&self) -> bool {
        if self
            .pieces
            .iter()
            .any(|piece| matches!(piece, Piece::Var(_) | Piece::Capture(_)))
        {
            return true;
        }
        let mut flat = String::new();
        for piece in &self.pieces {
            match piece {
                Piece::Text(text) => flat.push_str(text),
                Piece::Var(name) if name == "scheme" => flat.push_str("http"),
                Piece::Var(name)
                    if matches!(name.as_str(), "uri" | "document_uri" | "request_uri") =>
                {
                    flat.push('/');
                }
                Piece::Var(_) | Piece::Capture(_) => flat.push('h'),
            }
        }
        flat.starts_with("https://") || flat.starts_with("http://") || flat.starts_with('/')
    }

    /// Раскрыть шаблон с произвольным источником значений. Общий предел
    /// разворачивания (`MAX_EXPAND`) тот же, что у HTTP-запроса.
    pub(crate) fn expand_with<F>(&self, mut lookup: F, captures: &[String; 9]) -> Result<String, ()>
    where
        F: FnMut(&str) -> String,
    {
        let mut out = String::new();
        for piece in &self.pieces {
            let part = match piece {
                Piece::Text(text) => text.clone(),
                Piece::Var(name) => lookup(name),
                Piece::Capture(index) => captures
                    .get(usize::from(*index) - 1)
                    .cloned()
                    .unwrap_or_default(),
            };
            if out.len().saturating_add(part.len()) > super::MAX_EXPAND {
                return Err(());
            }
            out.push_str(&part);
        }
        Ok(out)
    }
}
