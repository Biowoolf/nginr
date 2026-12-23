//! Разбор аргументов командной строки и чистые части CLI-контракта.

use std::env;
use std::ffi::OsString;
use std::fmt;
use std::path::PathBuf;

pub const USAGE: &str = "\
использование:
  nginr [--] <конфиг>           запустить сервер
  nginr --test <конфиг>         проверить конфигурацию без запуска сервера
  nginr -t <конфиг>             то же, что --test
  nginr -s reload <конфиг>      на Windows перечитать конфигурацию работающего процесса
  nginr --print-default-config  вывести минимальный пример конфигурации в stdout
  nginr --help | -h             показать эту справку
  nginr --version | -V          показать версию и (если известен) commit сборки

Опции:
  -h, --help                    показать эту справку и выйти с кодом 0
  -V, --version                 показать «nginr <версия> (commit <hash>)»; без
                                известного commit — «nginr <версия>»
  -t, --test <конфиг>           загрузить и проверить конфигурацию, не открывая
                                сокеты, не запуская сервер и фоновые обработчики;
                                при ошибке печатает её в stderr и выходит с кодом 1
      --print-default-config    вывести в stdout минимальный валидный пример
                                конфигурации; файлы не создаются
  -s reload <конфиг>            на Windows послать работающему процессу reload
                                того же файла конфигурации; на Unix процесс
                                перечитывает конфигурацию по SIGHUP
      --                        конец опций; следующий аргумент — путь к конфигу

Коды возврата: 0 — успех, 1 — ошибка конфигурации/запуска сервера,
2 — ошибка аргументов командной строки (справка печатается в stderr).
Проверка --test может открыть (и создать) файлы журналов, указанные в конфиге:
их открывает загрузчик конфигурации. Порты и права на bind --test не проверяет.
";

pub const DEFAULT_CONFIG: &str = "\
# Минимальная валидная конфигурация nginr.
# Сохраните текст в файл и передайте его путь: nginr --test nginr.conf
events {
    worker_connections 1024;
}

http {
    server {
        listen 127.0.0.1:8080;
        root public;
        index index.html;
        location / {
            try_files $uri $uri/ =404;
        }
    }
}
";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Run(PathBuf),
    Test(PathBuf),
    SignalReload(PathBuf),
    PrintDefaultConfig,
    Help,
    Version,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArgsError {
    MissingConfig,
    MissingTestConfig,
    MissingSignal,
    UnknownSignal(String),
    UnknownOption(String),
    UnexpectedArgument(String),
}

impl fmt::Display for ArgsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingConfig => formatter.write_str("не указан путь к конфигурационному файлу"),
            Self::MissingTestConfig => {
                formatter.write_str("опция --test/-t требует путь к конфигурационному файлу")
            }
            Self::MissingSignal => {
                formatter.write_str("опция -s требует команду и путь к конфигурации")
            }
            Self::UnknownSignal(signal) => {
                write!(formatter, "неизвестная команда -s: {signal}")
            }
            Self::UnknownOption(option) => write!(formatter, "неизвестная опция: {option}"),
            Self::UnexpectedArgument(argument) => {
                write!(formatter, "лишний аргумент: {argument}")
            }
        }
    }
}

impl std::error::Error for ArgsError {}

/// Разбирает аргументы без имени программы.
///
/// Единственный позиционный аргумент — путь к конфигу. Опции проверяются
/// только до `--`; после `--` даже начинающийся с дефиса аргумент считается
/// путём. Путь после `--test`/`-t` тоже может начинаться с дефиса.
pub fn parse_args<I>(args: I) -> Result<Action, ArgsError>
where
    I: IntoIterator<Item = OsString>,
{
    let mut args = args.into_iter();
    let Some(first) = args.next() else {
        return Err(ArgsError::MissingConfig);
    };

    if let Some(option) = first.to_str() {
        match option {
            "-h" | "--help" => {
                reject_extra(&mut args)?;
                return Ok(Action::Help);
            }
            "-V" | "--version" => {
                reject_extra(&mut args)?;
                return Ok(Action::Version);
            }
            "--print-default-config" => {
                reject_extra(&mut args)?;
                return Ok(Action::PrintDefaultConfig);
            }
            "-t" | "--test" => {
                let Some(path) = args.next() else {
                    return Err(ArgsError::MissingTestConfig);
                };
                reject_extra(&mut args)?;
                return Ok(Action::Test(PathBuf::from(path)));
            }
            "-s" => {
                let Some(command) = args.next() else {
                    return Err(ArgsError::MissingSignal);
                };
                let Some(command) = command.to_str() else {
                    return Err(ArgsError::UnknownSignal(
                        command.to_string_lossy().into_owned(),
                    ));
                };
                if command != "reload" {
                    return Err(ArgsError::UnknownSignal(command.to_owned()));
                }
                let Some(path) = args.next() else {
                    return Err(ArgsError::MissingConfig);
                };
                reject_extra(&mut args)?;
                return Ok(Action::SignalReload(PathBuf::from(path)));
            }
            "--" => {
                let Some(path) = args.next() else {
                    return Err(ArgsError::MissingConfig);
                };
                reject_extra(&mut args)?;
                return Ok(Action::Run(PathBuf::from(path)));
            }
            option if option.starts_with('-') => {
                return Err(ArgsError::UnknownOption(option.to_owned()));
            }
            _ => {}
        }
    }

    reject_extra(&mut args)?;
    Ok(Action::Run(PathBuf::from(first)))
}

fn reject_extra<I>(args: &mut I) -> Result<(), ArgsError>
where
    I: Iterator<Item = OsString>,
{
    match args.next() {
        Some(argument) => Err(ArgsError::UnexpectedArgument(
            argument.to_string_lossy().into_owned(),
        )),
        None => Ok(()),
    }
}

/// Версия и необязательный настоящий commit сборки.
///
/// Commit можно встроить на этапе компиляции через `NGINR_BUILD_COMMIT` или
/// передать одноимённой переменной окружения во время запуска, если бинарник
/// не содержит встроенного значения. Принимаются только 7–64 hex-цифры;
/// произвольная строка не печатается как commit.
pub fn version_text() -> String {
    format_version(env!("CARGO_PKG_VERSION"), commit_hash().as_deref())
}

fn format_version(version: &str, commit: Option<&str>) -> String {
    match commit {
        Some(commit) => format!("nginr {version} (commit {commit})"),
        None => format!("nginr {version}"),
    }
}

fn commit_hash() -> Option<String> {
    if let Some(commit) = normalize_commit(option_env!("NGINR_BUILD_COMMIT")) {
        return Some(commit);
    }
    normalize_commit(env::var("NGINR_BUILD_COMMIT").ok().as_deref())
}

fn normalize_commit(value: Option<&str>) -> Option<String> {
    let value = value?.trim();
    if !(7..=64).contains(&value.len()) || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some(value.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::*;

    fn parse(args: &[&str]) -> Result<Action, ArgsError> {
        parse_args(args.iter().map(|argument| OsString::from(*argument)))
    }

    #[test]
    fn config_path_is_run_action() {
        assert_eq!(
            parse(&["nginr.conf"]),
            Ok(Action::Run(PathBuf::from("nginr.conf")))
        );
    }

    #[test]
    fn help_aliases_are_recognized() {
        assert_eq!(parse(&["--help"]), Ok(Action::Help));
        assert_eq!(parse(&["-h"]), Ok(Action::Help));
    }

    #[test]
    fn version_aliases_are_recognized() {
        assert_eq!(parse(&["--version"]), Ok(Action::Version));
        assert_eq!(parse(&["-V"]), Ok(Action::Version));
    }

    #[test]
    fn signal_reload_takes_a_config_path() {
        assert_eq!(
            parse(&["-s", "reload", "a.conf"]),
            Ok(Action::SignalReload(PathBuf::from("a.conf")))
        );
        assert_eq!(parse(&["-s"]), Err(ArgsError::MissingSignal));
        assert_eq!(parse(&["-s", "reload"]), Err(ArgsError::MissingConfig));
        assert_eq!(
            parse(&["-s", "stop", "a.conf"]),
            Err(ArgsError::UnknownSignal("stop".to_string()))
        );
        assert!(matches!(
            parse(&["-s", "reload", "a.conf", "b.conf"]),
            Err(ArgsError::UnexpectedArgument(_))
        ));
    }

    #[test]
    fn test_aliases_take_a_config_path() {
        assert_eq!(
            parse(&["--test", "a.conf"]),
            Ok(Action::Test(PathBuf::from("a.conf")))
        );
        assert_eq!(
            parse(&["-t", "a.conf"]),
            Ok(Action::Test(PathBuf::from("a.conf")))
        );
        assert_eq!(
            parse(&["--test", "--looks-like-an-option"]),
            Ok(Action::Test(PathBuf::from("--looks-like-an-option")))
        );
    }

    #[test]
    fn print_default_config_is_standalone() {
        assert_eq!(
            parse(&["--print-default-config"]),
            Ok(Action::PrintDefaultConfig)
        );
        assert!(matches!(
            parse(&["--print-default-config", "extra"]),
            Err(ArgsError::UnexpectedArgument(_))
        ));
    }

    #[test]
    fn double_dash_allows_dash_prefixed_config_paths() {
        assert_eq!(
            parse(&["--", "--help"]),
            Ok(Action::Run(PathBuf::from("--help")))
        );
        assert_eq!(parse(&["--", "-t"]), Ok(Action::Run(PathBuf::from("-t"))));
        assert_eq!(parse(&["--"]), Err(ArgsError::MissingConfig));
    }

    #[test]
    fn no_args_is_a_usage_error() {
        assert_eq!(parse(&[]), Err(ArgsError::MissingConfig));
    }

    #[test]
    fn unknown_options_are_usage_errors() {
        assert_eq!(
            parse(&["-x"]),
            Err(ArgsError::UnknownOption("-x".to_string()))
        );
        assert_eq!(
            parse(&["--unknown"]),
            Err(ArgsError::UnknownOption("--unknown".to_string()))
        );
    }

    #[test]
    fn missing_or_extra_test_arguments_are_usage_errors() {
        assert_eq!(parse(&["--test"]), Err(ArgsError::MissingTestConfig));
        assert_eq!(parse(&["-t"]), Err(ArgsError::MissingTestConfig));
        assert!(matches!(
            parse(&["--test", "a.conf", "b.conf"]),
            Err(ArgsError::UnexpectedArgument(_))
        ));
    }

    #[test]
    fn extra_config_arguments_are_usage_errors() {
        assert_eq!(
            parse(&["a.conf", "b.conf"]),
            Err(ArgsError::UnexpectedArgument("b.conf".to_string()))
        );
        assert_eq!(
            parse(&["a.conf", "--test"]),
            Err(ArgsError::UnexpectedArgument("--test".to_string()))
        );
    }

    #[test]
    fn standalone_options_reject_extra_arguments() {
        assert!(matches!(
            parse(&["--help", "extra"]),
            Err(ArgsError::UnexpectedArgument(_))
        ));
        assert!(matches!(
            parse(&["--version", "extra"]),
            Err(ArgsError::UnexpectedArgument(_))
        ));
    }

    #[test]
    fn version_text_includes_commit_only_when_known() {
        assert_eq!(format_version("1.2.3", None), "nginr 1.2.3");
        assert_eq!(
            format_version("1.2.3", Some("c604e45")),
            "nginr 1.2.3 (commit c604e45)"
        );
    }

    #[test]
    fn commit_normalization_rejects_non_hashes() {
        assert_eq!(normalize_commit(Some(" C604E45\n")), Some("c604e45".into()));
        assert_eq!(normalize_commit(Some("c604e4")), None);
        assert_eq!(normalize_commit(Some("not-a-commit")), None);
        assert_eq!(normalize_commit(Some("")), None);
        assert_eq!(normalize_commit(None), None);
    }

    #[test]
    fn default_config_is_commented_and_valid() {
        assert!(DEFAULT_CONFIG.starts_with('#'));
        assert!(DEFAULT_CONFIG.contains("events {"));
        assert!(DEFAULT_CONFIG.contains("http {"));

        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(DEFAULT_CONFIG.as_bytes()).unwrap();
        let config = nginr::load(file.path()).unwrap();
        assert!(config.warnings.is_empty());
    }
}
