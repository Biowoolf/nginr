//! Переменные запроса. Подстановка копирует строку и не разбирает результат как конфиг.
//!
//! Каталог разбит по обязанностям: шаблоны, разбор и валидация, runtime-состояние
//! запроса и builtins, вычисление `map`/`geo`/`split_clients`, исполнение
//! `rewrite`/`if`, лог-фаза и общие декодеры. Публичные и `pub(crate)` пути
//! `crate::vars::*` сохранены реэкспортами; `vars::tests` остаётся модулем тестов.

mod eval;
mod helpers;
mod log;
mod parser;
mod runtime;
mod script;
mod template;

#[cfg(test)]
mod tests;

const MAX_EXPAND: usize = 1024 * 1024;
const MAX_URI: usize = 8 * 1024;
const MAX_DEPTH: usize = 8;

pub(crate) use eval::{select_geo, select_map, select_split};
pub use eval::{Geo, GeoRange, Map, MapPrefixMask, MapRegex, Split, SplitArm};
pub use log::render_log_with;
pub(crate) use log::{log_msec, log_time_iso8601, log_time_local_at};
pub use log::{sanitize_log_path, AccessValues, LogEscape, LogSnapshot};
pub use parser::{
    compile_pattern, def_name, is_builtin, is_stream_builtin, parse_auth_template, parse_share,
    parse_stream_template, parse_template, stream_var_known, var_known,
};
pub(crate) use parser::{otel_var_seen, reset_otel_var_seen};
pub(crate) use runtime::DetachedReq;
pub use runtime::{FastcgiPolicy, HttpVars, Parts, Req};
pub use script::{run_ops, Cond, Effect, FileTest, Op, ReturnTo, RewriteFlag};
pub use template::Template;

#[allow(unused_imports)]
pub use log::escape_log;
#[allow(unused_imports)]
pub use runtime::GeoIp;
#[allow(unused_imports)]
pub use script::HeaderAdd;
#[allow(unused_imports)]
pub use script::{accept_rewritten, redirect_target};
