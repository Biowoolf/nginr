//! Переменные stream-сессии: каталог `map`/`geo` уровня `stream`, runtime
//! `set` из ngx_stream_rewrite_module и шесть встроенных переменных
//! соединения. Матчеры `map`/`geo` общие с HTTP (`crate::vars`).

use std::collections::HashMap;
use std::net::SocketAddr;

use crate::vars::{self, Geo, Map, Template};

use super::reply::ReturnContext;
use super::Pass;

const MAX_DEPTH: usize = 8;

/// Определения `map`/`geo`, общие для всех stream-серверов. В каталог
/// попадают только определения из блока `stream`; HTTP-каталог не смешивается.
#[derive(Debug, Clone, Default)]
pub struct StreamVarsCatalog {
    pub maps: Vec<Map>,
    pub geos: Vec<Geo>,
}

/// Один `set $name value` в server-блоке stream.
#[derive(Debug, Clone)]
pub struct StreamSet {
    pub name: String,
    pub value: Template,
}

/// Значения переменных одной stream-сессии (для UDP — одного датаграмма).
pub struct StreamVars<'a> {
    catalog: &'a StreamVarsCatalog,
    assigned: HashMap<String, String>,
    computed: HashMap<String, String>,
    captures: [String; 9],
    stack: Vec<String>,
    remote_addr: String,
    remote_port: String,
    server_addr: String,
    server_port: String,
    server_name: String,
    ssl_preread_server_name: String,
}

impl<'a> StreamVars<'a> {
    pub fn new(catalog: &'a StreamVarsCatalog, context: &ReturnContext<'_>) -> Self {
        let (server_addr, server_port) = match context.local {
            Some(local) => (local.ip().to_string(), local.port().to_string()),
            None => (String::new(), String::new()),
        };
        Self {
            catalog,
            assigned: HashMap::new(),
            computed: HashMap::new(),
            captures: std::array::from_fn(|_| String::new()),
            stack: Vec::new(),
            remote_addr: context.peer.ip().to_string(),
            remote_port: context.peer.port().to_string(),
            server_addr,
            server_port,
            server_name: context.server_name.to_string(),
            ssl_preread_server_name: context.sni.unwrap_or("").to_string(),
        }
    }

    /// Присвоить значение `set`. Оно видно последующим шаблонам сразу, но
    /// уже вычисленные не-volatile `map`/`geo` не сбрасываются.
    pub fn bind(&mut self, name: &str, value: String) {
        self.assigned.insert(name.to_string(), value);
    }

    pub fn expand(&mut self, template: &Template) -> Result<String, ()> {
        // `expand_with` вызывает `get` через замыкание; копия захватов
        // освобождает `self` для изменяемого заимствования.
        let captures = self.captures.clone();
        template.expand_with(|name| self.get(name), &captures)
    }

    pub fn get(&mut self, name: &str) -> String {
        if let Some(value) = self.assigned.get(name) {
            return value.clone();
        }
        if let Some(value) = self.computed.get(name) {
            return value.clone();
        }
        if self.stack.iter().any(|item| item == name) || self.stack.len() >= MAX_DEPTH {
            return String::new();
        }
        let catalog = self.catalog;
        if let Some(index) = catalog.maps.iter().position(|item| item.dest == name) {
            let volatile = catalog.maps[index].volatile;
            self.stack.push(name.to_string());
            let value = self.eval_map(index);
            self.stack.pop();
            if !volatile {
                self.computed.insert(name.to_string(), value.clone());
            }
            return value;
        }
        if let Some(index) = catalog.geos.iter().position(|item| item.dest == name) {
            let volatile = catalog.geos[index].volatile;
            self.stack.push(name.to_string());
            let value = self.eval_geo(index);
            self.stack.pop();
            if !volatile {
                self.computed.insert(name.to_string(), value.clone());
            }
            return value;
        }
        self.builtin(name)
    }

    fn eval_map(&mut self, index: usize) -> String {
        let map = &self.catalog.maps[index];
        let source = self.get(&map.source);
        let selection = vars::select_map(map, &source);
        match selection.captures {
            None => self.expand(selection.value).unwrap_or_default(),
            Some(captures) => {
                let saved = self.captures.clone();
                self.captures = captures;
                let value = self.expand(selection.value).unwrap_or_default();
                self.captures = saved;
                value
            }
        }
    }

    fn eval_geo(&mut self, index: usize) -> String {
        let geo = &self.catalog.geos[index];
        let source = self.get(&geo.source);
        let value = vars::select_geo(geo, &source);
        self.expand(value).unwrap_or_default()
    }

    fn builtin(&self, name: &str) -> String {
        match name {
            "remote_addr" => self.remote_addr.clone(),
            "remote_port" => self.remote_port.clone(),
            "server_addr" => self.server_addr.clone(),
            "server_port" => self.server_port.clone(),
            "server_name" => self.server_name.clone(),
            "ssl_preread_server_name" => self.ssl_preread_server_name.clone(),
            _ => String::new(),
        }
    }
}

/// Выполнить `set` в порядке конфигурации. Ошибка раскрытия (например,
/// превышение общего предела) закрывает соединение, не подставляя пустоту.
pub(super) fn apply_sets<'a>(
    catalog: &'a StreamVarsCatalog,
    sets: &[StreamSet],
    context: &ReturnContext<'_>,
) -> Result<StreamVars<'a>, ()> {
    let mut vars = StreamVars::new(catalog, context);
    for set in sets {
        let value = vars.expand(&set.value)?;
        vars.bind(&set.name, value);
    }
    Ok(vars)
}

/// Разобрать результат раскрытия динамического `proxy_pass`.
///
/// Поддерживаются только литеральный IP:port (включая `[IPv6]:port`) и
/// `unix:/path`. Имя upstream-группы, DNS-имя и `localhost` здесь не
/// разрешаются: у stream нет динамического resolver, а молчаливая блокировка
/// DNS-поиска в планировщике недопустима. Вызывающий закрывает соединение.
pub(super) fn resolve_dynamic_pass(text: &str) -> Result<Pass, &'static str> {
    if let Some(path) = text.strip_prefix("unix:") {
        if path.is_empty() || path.bytes().any(|byte| byte == 0) {
            return Err("upstream");
        }
        return Ok(Pass::Unix(std::path::PathBuf::from(path)));
    }
    match text.parse::<SocketAddr>() {
        Ok(addr) => Ok(Pass::Direct(addr)),
        Err(_) => Err("upstream"),
    }
}
