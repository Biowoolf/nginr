//! Значение `return` в stream-сервере. Шаблон общий с остальными stream-
//! переменными (`crate::vars::Template`), но допустимые имена ограничены
//! stream-каталогом: шестью встроенными переменными соединения, `map`/`geo`
//! и `set` этого stream-конфига.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;

use super::variables::{StreamVars, StreamVarsCatalog};

/// Разобранное значение `return`: шаблон из текста и ссылок на переменные.
/// Подстановка возвращает байты UTF-8 исходного текста и значений.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReturnText {
    template: crate::vars::Template,
}

/// Факты соединения, доступные встроенным переменным stream.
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
    /// Разбирает один аргумент директивы `return` без дополнительных
    /// переменных конфига (используется тестами и как базовый шаблон).
    pub fn parse(raw: &str) -> Result<Self, String> {
        let template = crate::vars::parse_stream_template(raw, false, &HashSet::new())?;
        Ok(Self { template })
    }

    pub(crate) fn from_template(template: crate::vars::Template) -> Self {
        Self { template }
    }

    /// Раскрывает шаблон в уже подготовленной сессии с `map`/`geo`/`set`.
    pub(crate) fn expand_with(&self, vars: &mut StreamVars) -> Vec<u8> {
        vars.expand(&self.template).unwrap_or_default().into_bytes()
    }

    /// Раскрывает шаблон только со встроенными переменными соединения.
    pub fn expand(&self, context: &ReturnContext<'_>) -> Vec<u8> {
        let catalog = Arc::new(StreamVarsCatalog::default());
        let mut vars = StreamVars::new(catalog, context);
        self.expand_with(&mut vars)
    }
}
