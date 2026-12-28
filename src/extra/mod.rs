//! Независимые дополнения location: модель [`Extra`], referer, secure_link,
//! autoindex/stub_status, userid, WebDAV, FLV/MP4, image, XSLT и OTel-спаны.
//!
//! Подмодули приватны; публичные и `pub(crate)` имена сохранены на прежних
//! путях `crate::extra::*` реэкспортами ниже.

mod autoindex;
mod browser;
mod dav;
mod empty_gif;
mod image_filter;
mod media;
mod referer;
mod secure_link;
mod span;
mod stub_status;
#[cfg(test)]
mod tests;
mod userid;
mod xslt;

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use tokio::sync::{Semaphore, SemaphorePermit};

use crate::vars::Template;

fn cpu_slots() -> &'static Semaphore {
    static SLOTS: OnceLock<Semaphore> = OnceLock::new();
    SLOTS.get_or_init(|| {
        let n = std::thread::available_parallelism()
            .map(|count| count.get())
            .unwrap_or(1);
        Semaphore::new(n.max(1))
    })
}

/// Не больше одного CPU-преобразования на поток. Ждёт свободный слот.
pub(crate) async fn cpu_permit() -> SemaphorePermit<'static> {
    cpu_slots()
        .acquire()
        .await
        .unwrap_or_else(|_| unreachable!("семафор CPU не закрывается"))
}

fn auth_slots() -> &'static Semaphore {
    static SLOTS: OnceLock<Semaphore> = OnceLock::new();
    SLOTS.get_or_init(|| {
        let n = std::thread::available_parallelism()
            .map(|count| count.get())
            .unwrap_or(1);
        Semaphore::new(n.saturating_mul(4).max(1))
    })
}

/// Одновременных подзапросов `auth_request` не больше четырёх на поток.
pub(crate) async fn auth_permit() -> SemaphorePermit<'static> {
    auth_slots()
        .acquire()
        .await
        .unwrap_or_else(|_| unreachable!("семафор auth_request не закрывается"))
}

/// Счётчики приёма. `active` — тот же атом, что читает `Server::active`.
pub struct Live {
    pub active: Arc<AtomicUsize>,
    pub accepts: AtomicU64,
    pub handled: AtomicU64,
    pub requests: AtomicU64,
    /// Соединения, которые сейчас читают заголовок запроса (`stub_status` Reading).
    pub reading: AtomicUsize,
    /// Соединения, которые сейчас пишут ответ (`stub_status` Writing).
    pub writing: AtomicUsize,
    /// Keep-alive соединения, ждущие следующий запрос (`stub_status` Waiting).
    pub waiting: AtomicUsize,
    /// Монотонный идентификатор HTTP-запроса в пределах процесса.
    pub next_request_id: AtomicU64,
    pub responses_1xx: AtomicU64,
    pub responses_2xx: AtomicU64,
    pub responses_3xx: AtomicU64,
    pub responses_4xx: AtomicU64,
    pub responses_5xx: AtomicU64,
    pub responses_other: AtomicU64,
}

impl Live {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            active: Arc::new(AtomicUsize::new(0)),
            accepts: AtomicU64::new(0),
            handled: AtomicU64::new(0),
            requests: AtomicU64::new(0),
            reading: AtomicUsize::new(0),
            writing: AtomicUsize::new(0),
            waiting: AtomicUsize::new(0),
            next_request_id: AtomicU64::new(0),
            responses_1xx: AtomicU64::new(0),
            responses_2xx: AtomicU64::new(0),
            responses_3xx: AtomicU64::new(0),
            responses_4xx: AtomicU64::new(0),
            responses_5xx: AtomicU64::new(0),
            responses_other: AtomicU64::new(0),
        })
    }

    /// Принятое соединение, которое сервер берёт в работу.
    pub fn accepted(&self) {
        self.accepts.fetch_add(1, Ordering::Relaxed);
        self.handled.fetch_add(1, Ordering::Relaxed);
    }

    /// Учитывает принятый HTTP-запрос и выдаёт его идентификатор для журнала.
    pub fn request(&self) -> u64 {
        self.requests.fetch_add(1, Ordering::Relaxed);
        self.next_request_id
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1)
    }

    /// Учитывает окончательный HTTP-статус, который сервер сформировал клиенту.
    pub fn response(&self, status: u16) {
        let counter = match status {
            100..=199 => &self.responses_1xx,
            200..=299 => &self.responses_2xx,
            300..=399 => &self.responses_3xx,
            400..=499 => &self.responses_4xx,
            500..=599 => &self.responses_5xx,
            _ => &self.responses_other,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexFormat {
    Html,
    Json,
    Jsonp,
    Xml,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefererHost {
    /// Шаблон хоста в нижнем регистре: `example.com`, `*.example.com`,
    /// `.example.com` или `example.*`.
    pub pattern: String,
    /// Необязательная URI-часть (начинается с `/`).
    pub path: Option<String>,
}

/// Скомпилированное регистронезависимое регулярное выражение referer'а.
#[derive(Debug, Clone)]
pub struct RefererRegex {
    pub pattern: String,
    pub compiled: regex::bytes::Regex,
}

impl PartialEq for RefererRegex {
    fn eq(&self, other: &Self) -> bool {
        self.pattern == other.pattern
    }
}

impl Eq for RefererRegex {}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Referers {
    pub none: bool,
    pub blocked: bool,
    pub server_names: bool,
    /// Имена серверов enclosing-сервера (заполняются при финализации server).
    pub server_names_values: Vec<String>,
    pub hosts: Vec<RefererHost>,
    pub regex: Vec<RefererRegex>,
}

impl Referers {
    /// Пустой набор правил nginx считает «всё валидно» (переменная пустая).
    pub fn has_rules(&self) -> bool {
        self.server_names || !self.hosts.is_empty() || !self.regex.is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UseridMode {
    Off,
    On,
    /// Кука версии 1 (`userid v1`): service, время, start value и sequencer.
    V1,
    Log,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UseridExpiry {
    Off,
    Max,
    Seconds(u64),
}

/// Флаги куки `userid_flags`. Пока директива не задана, сохраняется прежнее
/// поведение nginr: всегда `HttpOnly`, и `Secure` на HTTPS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UseridFlags {
    pub specified: bool,
    pub httponly: bool,
    pub secure: bool,
}

impl Default for UseridFlags {
    fn default() -> Self {
        Self {
            specified: false,
            httponly: true,
            secure: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Userid {
    pub mode: UseridMode,
    pub name: String,
    pub path: String,
    pub domain: Option<String>,
    pub expires: UseridExpiry,
    pub service: Option<u64>,
    pub flags: UseridFlags,
    /// `userid_mark`: символ метки или `None` при `off`.
    pub mark: Option<char>,
    /// `userid_p3p`: значение заголовка P3P; `None` — `none`/не задано.
    pub p3p: Option<String>,
}

impl Default for Userid {
    fn default() -> Self {
        Self {
            mode: UseridMode::Off,
            name: "uid".to_string(),
            path: "/".to_string(),
            domain: None,
            expires: UseridExpiry::Off,
            service: None,
            flags: UseridFlags::default(),
            mark: None,
            p3p: None,
        }
    }
}

/// Методы WebDAV, которые location явно перечислил. По умолчанию все выключены.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DavMethods {
    pub put: bool,
    pub delete: bool,
    pub mkcol: bool,
    pub copy: bool,
    pub relocate: bool,
    pub propfind: bool,
}

impl DavMethods {
    pub fn allows(self, method: &str) -> bool {
        match method {
            "PUT" => self.put,
            "DELETE" => self.delete,
            "MKCOL" => self.mkcol,
            "COPY" => self.copy,
            "MOVE" => self.relocate,
            "PROPFIND" => self.propfind,
            _ => false,
        }
    }

    pub fn allow_header(self) -> String {
        let mut parts = vec!["GET", "HEAD"];
        if self.put {
            parts.push("PUT");
        }
        if self.delete {
            parts.push("DELETE");
        }
        if self.mkcol {
            parts.push("MKCOL");
        }
        if self.copy {
            parts.push("COPY");
        }
        if self.relocate {
            parts.push("MOVE");
        }
        if self.propfind {
            parts.push("PROPFIND");
        }
        parts.join(", ")
    }
}

/// Параметры постобработки итоговой картинки (`image_filter_sharpen`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ImageOptions {
    /// Процент усиления резкости; 0 — без обработки (значение nginx по умолчанию).
    pub sharpen: u32,
}

/// Параметры кодирования итогового файла `image_filter`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageEncode {
    pub jpeg_quality: u8,
    pub webp_quality: u8,
    pub interlace: bool,
    pub transparency: bool,
}

impl Default for ImageEncode {
    fn default() -> Self {
        Self {
            jpeg_quality: 75,
            webp_quality: 80,
            interlace: false,
            transparency: true,
        }
    }
}

/// Геометрическая операция `image_filter`, к которой применимы [`ImageOptions`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageProcess {
    Rotate(u16),
    Resize { width: u32, height: u32 },
    Crop { width: u32, height: u32 },
}

/// Что делать с телом картинки. По умолчанию фильтр выключен.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageFilter {
    Off,
    Test,
    Size,
    Rotate(u16),
    Resize {
        width: u32,
        height: u32,
    },
    Crop {
        width: u32,
        height: u32,
    },
    /// rotate/resize/crop с нестандартными параметрами постобработки.
    /// Старые варианты остаются для параметров по умолчанию и совместимости.
    Processed(ImageProcess, ImageOptions),
}

impl ImageFilter {
    /// Применяет параметры постобработки к геометрической операции. Для
    /// `off`/`test`/`size` параметры не нужны: nginx их не использует.
    pub fn with_options(self, options: ImageOptions) -> Self {
        if options == ImageOptions::default() {
            return self;
        }
        let process = match self {
            ImageFilter::Rotate(degrees) => ImageProcess::Rotate(degrees),
            ImageFilter::Resize { width, height } => ImageProcess::Resize { width, height },
            ImageFilter::Crop { width, height } => ImageProcess::Crop { width, height },
            ImageFilter::Processed(process, _) => return ImageFilter::Processed(process, options),
            other => return other,
        };
        ImageFilter::Processed(process, options)
    }
}

/// Параметр XSLT. Значение — литерал или уже известная переменная.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XsltParam {
    pub name: String,
    pub value: Template,
}

/// Современный `secure_link`/`secure_link_md5`. Оба выражения разворачиваются
/// на запросе; в nginx пара обязательна, иначе `$secure_link` пуст.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecureLink {
    /// Выражение вида `$arg_md5,$arg_expires`: хеш и необязательный срок.
    pub expires: Template,
    /// Выражение, из которого считается MD5.
    pub md5: Template,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Extra {
    pub autoindex: bool,
    pub exact_size: bool,
    pub localtime: bool,
    pub format: IndexFormat,
    pub random_index: bool,
    pub stub_status: bool,
    pub empty_gif: bool,
    pub browser: Browser,
    pub referers: Option<Referers>,
    pub secure: Option<String>,
    pub secure_link: Option<SecureLink>,
    pub userid: Userid,
    pub dav: DavMethods,
    pub dav_access: DavAccess,
    pub create_parents: bool,
    pub min_delete_depth: u32,
    pub flv: bool,
    pub mp4: bool,
    pub mp4_key_frame: bool,
    /// `mp4_limit_rate`: байт/с после `mp4_limit_rate_after`. `0` — без лимита.
    pub mp4_limit_rate: u64,
    /// `mp4_limit_rate_after`: байт без лимита в начале ответа. nginx default 1m.
    pub mp4_limit_rate_after: u64,
    /// `mp4_buffer_size`: начальное окно разбора. nginx default 512K.
    pub mp4_buffer_size: u64,
    /// `mp4_max_buffer_size`: потолок буфера moov. nginx default 10M.
    pub mp4_max_buffer_size: u64,
    pub image: ImageFilter,
    pub image_sharpen: u32,
    pub jpeg_quality: u8,
    pub webp_quality: u8,
    pub image_interlace: bool,
    pub image_transparency: bool,
    pub xslt: Vec<PathBuf>,
    pub xslt_params: Vec<XsltParam>,
    pub xslt_types: Vec<String>,
    pub xslt_last_modified: bool,
    pub xml_entities: Option<String>,
    pub trace: Trace,
}

impl Default for Extra {
    fn default() -> Self {
        Self {
            autoindex: false,
            exact_size: true,
            localtime: false,
            format: IndexFormat::Html,
            random_index: false,
            stub_status: false,
            empty_gif: false,
            browser: Browser::default(),
            referers: None,
            secure: None,
            secure_link: None,
            userid: Userid::default(),
            dav: DavMethods::default(),
            dav_access: DavAccess::default(),
            create_parents: false,
            min_delete_depth: 0,
            flv: false,
            mp4: false,
            mp4_key_frame: false,
            mp4_limit_rate: 0,
            mp4_limit_rate_after: 1024 * 1024,
            mp4_buffer_size: 512 * 1024,
            mp4_max_buffer_size: 10 * 1024 * 1024,
            image: ImageFilter::Off,
            image_sharpen: 0,
            jpeg_quality: 75,
            webp_quality: 80,
            image_interlace: false,
            image_transparency: true,
            xslt: Vec::new(),
            xslt_params: Vec::new(),
            xslt_types: vec!["text/xml".to_string()],
            xslt_last_modified: false,
            xml_entities: None,
            trace: Trace::default(),
        }
    }
}

/// Эффективная OTel-конфигурация location'а (http/server/location).
pub use crate::otel::OtelLevel as Trace;

impl std::fmt::Debug for Extra {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Extra")
            .field("autoindex", &self.autoindex)
            .field("exact_size", &self.exact_size)
            .field("localtime", &self.localtime)
            .field("format", &self.format)
            .field("random_index", &self.random_index)
            .field("stub_status", &self.stub_status)
            .field("empty_gif", &self.empty_gif)
            .field("browser", &self.browser)
            .field("referers", &self.referers)
            .field("secure", &self.secure.as_ref().map(|_| "скрыт"))
            .field("secure_link", &self.secure_link.as_ref().map(|_| "задан"))
            .field("userid", &self.userid)
            .field("dav", &self.dav)
            .field("dav_access", &self.dav_access)
            .field("create_parents", &self.create_parents)
            .field("min_delete_depth", &self.min_delete_depth)
            .field("flv", &self.flv)
            .field("mp4", &self.mp4)
            .field("mp4_key_frame", &self.mp4_key_frame)
            .field("mp4_limit_rate", &self.mp4_limit_rate)
            .field("mp4_limit_rate_after", &self.mp4_limit_rate_after)
            .field("mp4_buffer_size", &self.mp4_buffer_size)
            .field("mp4_max_buffer_size", &self.mp4_max_buffer_size)
            .field("image", &self.image)
            .field("image_sharpen", &self.image_sharpen)
            .field("jpeg_quality", &self.jpeg_quality)
            .field("webp_quality", &self.webp_quality)
            .field("image_interlace", &self.image_interlace)
            .field("image_transparency", &self.image_transparency)
            .field("xslt", &self.xslt.len())
            .field("xslt_params", &self.xslt_params.len())
            .field("xslt_types", &self.xslt_types)
            .field("xslt_last_modified", &self.xslt_last_modified)
            .field("xml_entities", &self.xml_entities.as_ref().map(|_| "задан"))
            .field("trace", &self.trace)
            .finish()
    }
}

pub struct Listed {
    pub content_type: &'static str,
    pub body: String,
}

pub use self::autoindex::{autoindex, random_regular};
pub use self::browser::{
    msie_browser, parse_version_arg, Browser, BrowserDraft, BrowserName, ModernBrowser,
};
pub use self::dav::{
    begin_put, copy_jailed, delete_jailed, destination_path, mkcol_jailed, move_jailed,
    propfind_depth, propfind_xml_body, DavAccess, PendingPut,
};
pub use self::empty_gif::{EMPTY_GIF, EMPTY_GIF_MODIFIED};
#[cfg(test)]
pub use self::media::mp4_offset;
pub use self::media::{
    mp4_offset_scan, parse_byte_offset, query_start, valid_seconds, Mp4Fail, FLV_PREFIX,
};
pub use self::referer::referer_blocked;
pub use self::secure_link::unlock_uri;
pub use self::stub_status::stub_body;
pub use self::userid::{scope_uid, uid_got, uid_set, userid_cookie};

pub(crate) use self::image_filter::{filter_image_blocking, ImageOut};
pub(crate) use self::referer::referer_invalid;
pub(crate) use self::secure_link::{base64url_decode, md5_digest};

#[allow(unused_imports)]
pub(crate) use self::secure_link::base64url;
pub(crate) use self::xslt::{
    transform_xml_blocking, transform_xml_blocking_with_entities, xml_entities_valid, xslt_values,
};

#[allow(unused_imports)]
pub(crate) use self::image_filter::ImageFail;
#[allow(unused_imports)]
pub(crate) use self::secure_link::link_token;
#[allow(unused_imports)]
pub(crate) use self::xslt::{XsltFail, XsltOut};

#[cfg(test)]
pub(crate) use self::autoindex::{human_size, stamp};
#[cfg(test)]
pub(crate) use self::image_filter::filter_image;
#[cfg(test)]
pub(crate) use self::referer::referer_allows;
#[cfg(test)]
pub(crate) use self::secure_link::md5_base64url;
#[cfg(test)]
pub(crate) use self::xslt::transform_xml;
