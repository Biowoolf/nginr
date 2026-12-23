//! Переменные stream-сессии: каталог `map`/`geo`/`split_clients` уровня
//! `stream`, runtime `set` из ngx_stream_rewrite_module, встроенные переменные
//! соединения и финальные величины access-лога (статус, байты, upstream,
//! время). Матчеры общие с HTTP (`crate::vars`), но каталог переменных —
//! только stream; HTTP-имена здесь недоступны.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::config::AccessLogSink;
use crate::vars::{self, Geo, GeoIp, LogEscape, Map, Split, Template};

use super::reply::ReturnContext;
use super::route::select_seat;
use super::{Meta, Pass};

const MAX_DEPTH: usize = 8;

/// Определения `map`/`geo`/`split_clients`, общие для всех stream-серверов.
/// В каталог попадают только определения из блока `stream`; HTTP-каталог
/// не смешивается.
#[derive(Debug, Clone, Default)]
pub struct StreamVarsCatalog {
    pub maps: Vec<Map>,
    pub geos: Vec<Geo>,
    pub splits: Vec<Split>,
    pub geoip: GeoIp,
}

/// Один `set $name value` в server-блоке stream.
#[derive(Debug, Clone)]
pub struct StreamSet {
    pub name: String,
    pub value: Template,
}

/// Одна попытка подключения к upstream (TCP-соединение или UDP-сокет).
/// `connect_time` в nginx появляется только после успешного connect (для
/// `proxy_ssl on` — включая TLS-рукопожатие); `session_time` — от начала
/// попытки до её конца либо до завершения всей сессии.
#[derive(Debug, Clone)]
pub(super) struct UpstreamAttempt {
    pub(super) addr: String,
    pub(super) started: Instant,
    pub(super) connected_at: Option<Instant>,
    pub(super) ended: Option<Instant>,
    pub(super) bytes_sent: u64,
    pub(super) bytes_received: u64,
}

impl UpstreamAttempt {
    pub(super) fn connected(addr: String, started: Instant, at: Instant) -> Self {
        Self {
            addr,
            started,
            connected_at: Some(at),
            ended: None,
            bytes_sent: 0,
            bytes_received: 0,
        }
    }

    pub(super) fn failed(addr: String, started: Instant, ended: Instant) -> Self {
        Self {
            addr,
            started,
            connected_at: None,
            ended: Some(ended),
            bytes_sent: 0,
            bytes_received: 0,
        }
    }
}

/// Значения переменных одной stream-сессии (для UDP — одного датаграмма).
/// Каталог держится через `Arc`, чтобы готовые значения можно было перенести
/// в лог-фазу после завершения сессии.
pub struct StreamVars {
    catalog: Arc<StreamVarsCatalog>,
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
    /// `$protocol`: TCP либо UDP (ngx_stream_core_module).
    protocol: String,
    /// `$status`: до финализации 0 (nginx печатает `000`), в лог-фазе — код.
    status: u16,
    /// `$bytes_sent` — байты, отправленные клиенту.
    bytes_sent: u64,
    /// `$bytes_received` — байты, принятые от клиента.
    bytes_received: u64,
    started: Instant,
    finished: Option<Instant>,
    attempts: Vec<UpstreamAttempt>,
    /// Один снимок времени на всю строку лога: `$time_local`, `$msec` и
    /// `$time_iso8601` не должны расходиться по миллисекундам.
    log_now: Option<time::OffsetDateTime>,
}

impl StreamVars {
    pub fn new(catalog: Arc<StreamVarsCatalog>, context: &ReturnContext<'_>) -> Self {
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
            protocol: "TCP".to_string(),
            status: 0,
            bytes_sent: 0,
            bytes_received: 0,
            started: Instant::now(),
            finished: None,
            attempts: Vec::new(),
            log_now: None,
        }
    }

    /// Присвоить значение `set`. Оно видно последующим шаблонам сразу, но
    /// уже вычисленные не-volatile `map`/`geo` не сбрасываются.
    pub fn bind(&mut self, name: &str, value: String) {
        self.assigned.insert(name.to_string(), value);
    }

    /// Установить `$protocol` (UDP-обработчик вызывает это сразу после
    /// создания переменных; у TCP значение по умолчанию уже верное).
    pub(super) fn set_protocol(&mut self, protocol: &str) {
        self.protocol = protocol.to_string();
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
        if let Some(index) = self.catalog.maps.iter().position(|item| item.dest == name) {
            let volatile = self.catalog.maps[index].volatile;
            self.stack.push(name.to_string());
            let value = self.eval_map(index);
            self.stack.pop();
            if !volatile {
                self.computed.insert(name.to_string(), value.clone());
            }
            return value;
        }
        if let Some(index) = self.catalog.geos.iter().position(|item| item.dest == name) {
            let volatile = self.catalog.geos[index].volatile;
            self.stack.push(name.to_string());
            let value = self.eval_geo(index);
            self.stack.pop();
            if !volatile {
                self.computed.insert(name.to_string(), value.clone());
            }
            return value;
        }
        // Как в HTTP: `split_clients` всегда кэшируется, флага volatile нет.
        if let Some(index) = self
            .catalog
            .splits
            .iter()
            .position(|item| item.dest == name)
        {
            self.stack.push(name.to_string());
            let value = self.eval_split(index);
            self.stack.pop();
            self.computed.insert(name.to_string(), value.clone());
            return value;
        }
        self.builtin(name)
    }

    /// Отрисовать шаблон `log_format`/`if=` по финальным значениям.
    fn expand_log(&mut self, template: &Template, escape: LogEscape) -> Result<String, ()> {
        vars::render_log_with(template, escape, |name| self.log_value(name))
    }

    /// Значение переменной в лог-фазе. `None` — nginx-овское «not found»:
    /// для `escape=default` печатается `-`, для `json`/`none` — пусто.
    fn log_value(&mut self, name: &str) -> Option<String> {
        match name {
            "upstream_addr"
            | "upstream_bytes_sent"
            | "upstream_bytes_received"
            | "upstream_connect_time"
            | "upstream_session_time" => {
                if self.attempts.is_empty() {
                    None
                } else {
                    Some(self.upstream_value(name))
                }
            }
            "ssl_preread_server_name" if self.ssl_preread_server_name.is_empty() => None,
            _ => Some(self.get(name)),
        }
    }

    /// Отрисовать и записать строку одного `access_log`. Условие `if=`
    /// проверяется здесь же, уже по финальным значениям; пустое значение и
    /// `0` подавляют запись. Несколько приёмников пишут независимо.
    pub(super) fn write_access_log(&mut self, sink: &AccessLogSink) {
        if let Some(condition) = &sink.condition {
            let pass = self
                .expand(condition)
                .is_ok_and(|value| !value.is_empty() && value != "0");
            if !pass {
                return;
            }
        }
        if let Ok(line) = self.expand_log(&sink.format.template, sink.format.escape) {
            sink.write_line(&line);
        }
    }

    fn eval_map(&mut self, index: usize) -> String {
        // Копия описания освобождает `self` для изменяемого заимствования:
        // вычисление map рекурсивно читает другие переменные той же сессии.
        let map = self.catalog.maps[index].clone();
        let source = self.get(&map.source);
        let selection = vars::select_map(&map, &source);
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
        let geo = self.catalog.geos[index].clone();
        let source = self.get(&geo.source);
        let value = vars::select_geo(&geo, &source);
        self.expand(value).unwrap_or_default()
    }

    fn eval_split(&mut self, index: usize) -> String {
        // Копия описания освобождает `self` для изменяемого заимствования:
        // ключ и значение ветки могут ссылаться на другие переменные сессии.
        let split = self.catalog.splits[index].clone();
        let key = self.expand(&split.key).unwrap_or_default();
        match vars::select_split(&split, &key) {
            Some(value) => self.expand(value).unwrap_or_default(),
            None => String::new(),
        }
    }

    fn builtin(&self, name: &str) -> String {
        match name {
            // Как и в HTTP-каталоге проекта, binary_remote_addr пока отдаёт
            // текстовый адрес: бинарная форма потребовала бы байтовых
            // значений в шаблоне лога.
            "remote_addr" | "binary_remote_addr" => self.remote_addr.clone(),
            "remote_port" => self.remote_port.clone(),
            "server_addr" => self.server_addr.clone(),
            "server_port" => self.server_port.clone(),
            "server_name" => self.server_name.clone(),
            "ssl_preread_server_name" => self.ssl_preread_server_name.clone(),
            "protocol" => self.protocol.clone(),
            "status" => format!("{:03}", self.status),
            "bytes_sent" => self.bytes_sent.to_string(),
            "bytes_received" => self.bytes_received.to_string(),
            "session_time" => {
                let ended = self.finished.unwrap_or_else(Instant::now);
                seconds(ended.saturating_duration_since(self.started))
            }
            "time_local" => vars::log_time_local_at(self.log_now.unwrap_or_else(now_local)),
            "msec" => vars::log_msec(self.log_now.unwrap_or_else(now_local)),
            "time_iso8601" => vars::log_time_iso8601(self.log_now.unwrap_or_else(now_local)),
            // Как и в HTTP-каталоге проекта, $nginx_version честно отдаёт
            // версию nginr, а не чужой строки nginx.
            "nginx_version" => env!("CARGO_PKG_VERSION").to_string(),
            "pid" => std::process::id().to_string(),
            "hostname" => crate::config::system_hostname(),
            "geoip_country_code" => self.catalog.geoip.country_code(&self.remote_addr),
            "geoip_city" => self.catalog.geoip.city_name(&self.remote_addr),
            "geoip_org" => self.catalog.geoip.org_name(&self.remote_addr),
            "upstream_addr"
            | "upstream_bytes_sent"
            | "upstream_bytes_received"
            | "upstream_connect_time"
            | "upstream_session_time" => {
                if self.attempts.is_empty() {
                    String::new()
                } else {
                    self.upstream_value(name)
                }
            }
            _ => String::new(),
        }
    }

    /// Значения `$upstream_*` в формате nginx: попытки разделены `", "`,
    /// времена — секунды с тремя знаками после точки, несостоявшийся connect
    /// печатается как `-`.
    fn upstream_value(&self, name: &str) -> String {
        let ended = self.finished;
        let values: Vec<String> = self
            .attempts
            .iter()
            .map(|attempt| match name {
                "upstream_addr" => attempt.addr.clone(),
                "upstream_bytes_sent" => attempt.bytes_sent.to_string(),
                "upstream_bytes_received" => attempt.bytes_received.to_string(),
                "upstream_connect_time" => match attempt.connected_at {
                    Some(at) => seconds(at.saturating_duration_since(attempt.started)),
                    None => "-".to_string(),
                },
                "upstream_session_time" => {
                    let end = attempt.ended.or(ended).unwrap_or_else(Instant::now);
                    seconds(end.saturating_duration_since(attempt.started))
                }
                _ => String::new(),
            })
            .collect();
        values.join(", ")
    }

    /// Зафиксировать финальные runtime-величины сессии и один снимок времени.
    /// Некэшированные `map`/`geo` пересчитываются в лог-фазе по финальным
    /// значениям: иначе `$status`/`$bytes_sent`/`$upstream_*`, вычисленные
    /// раньше (например, через `set`), остались бы устаревшими.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn finalize_log(
        &mut self,
        status: u16,
        bytes_sent: u64,
        bytes_received: u64,
        attempts: Vec<UpstreamAttempt>,
        started: Instant,
        finished: Instant,
    ) {
        self.status = status;
        self.bytes_sent = bytes_sent;
        self.bytes_received = bytes_received;
        self.attempts = attempts;
        self.started = started;
        self.finished = Some(finished);
        self.log_now = Some(now_local());
        self.computed.clear();
    }
}

fn now_local() -> time::OffsetDateTime {
    time::OffsetDateTime::now_local().unwrap_or_else(|_| time::OffsetDateTime::now_utc())
}

/// Секунды с миллисекундным разрешением и ровно тремя знаками после точки.
fn seconds(value: Duration) -> String {
    format!("{}.{:03}", value.as_secs(), value.subsec_millis())
}

/// Завершить лог-фазу сессии: зафиксировать финальные значения и записать по
/// строке в каждый действующий access_log. Если до выбора server переменные
/// ещё не создавались (ошибка PROXY protocol, preread, TLS-рукопожатия и
/// т.п.), берётся default server этого listen — как в nginx.
#[allow(clippy::too_many_arguments)]
pub(super) fn emit_access_log(
    selected: Option<(StreamVars, Option<Vec<Arc<AccessLogSink>>>)>,
    meta: &Meta,
    peer: SocketAddr,
    local: Option<SocketAddr>,
    sni: Option<&str>,
    protocol: &'static str,
    status: u16,
    bytes_sent: u64,
    bytes_received: u64,
    attempts: Vec<UpstreamAttempt>,
    started: Instant,
    finished: Instant,
) {
    if meta.seats.is_empty() {
        return;
    }
    let (mut vars, logs) = match selected {
        Some((vars, logs)) => (vars, logs.unwrap_or_default()),
        None => {
            let virt = &select_seat(&meta.seats, sni).virt;
            if virt.access_logs.is_empty() {
                return;
            }
            let context = ReturnContext {
                peer,
                local,
                server_name: virt.names.first().map(String::as_str).unwrap_or(""),
                sni,
            };
            let vars = StreamVars::new(Arc::clone(&virt.var_catalog), &context);
            (vars, virt.access_logs.clone())
        }
    };
    if logs.is_empty() {
        return;
    }
    vars.set_protocol(protocol);
    vars.finalize_log(
        status,
        bytes_sent,
        bytes_received,
        attempts,
        started,
        finished,
    );
    for sink in &logs {
        vars.write_access_log(sink);
    }
}

/// Выполнить `set` в порядке конфигурации. Ошибка раскрытия (например,
/// превышение общего предела) закрывает соединение, не подставляя пустоту.
pub(super) fn apply_sets(
    catalog: Arc<StreamVarsCatalog>,
    sets: &[StreamSet],
    context: &ReturnContext<'_>,
) -> Result<StreamVars, ()> {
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
