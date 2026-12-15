use std::ffi::OsString;
use std::fs;
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::process::Output;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_nginr"))
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn write_config(dir: &Path, name: &str, text: &str) -> std::path::PathBuf {
    let path = dir.join(name);
    fs::write(&path, text).unwrap();
    path
}

#[test]
fn usage_without_args_exits_2() {
    let output = bin().output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    let err = stderr(&output);
    assert!(err.contains("использование"), "{err}");
    assert!(err.contains("--test"), "{err}");
    assert!(err.contains("--print-default-config"), "{err}");
    assert!(stdout(&output).is_empty());
}

#[test]
fn missing_file_exits_1() {
    let output = bin().arg("нет-такого-файла.toml").output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    let err = stderr(&output);
    assert!(err.contains("не удалось прочитать"), "{err}");
}

#[test]
fn config_without_limits_exits_1() {
    let path = std::env::temp_dir().join(format!("nginr-cli-{}.toml", std::process::id()));
    std::fs::write(&path, "listen = \"127.0.0.1:9\"\n").unwrap();
    let output = bin().arg(&path).output().unwrap();
    let _ = std::fs::remove_file(&path);
    assert_eq!(output.status.code(), Some(1));
    let err = stderr(&output);
    assert!(err.contains("конфиг не разобран"), "{err}");
}

#[test]
fn help_aliases_print_usage_and_succeed() {
    for option in ["--help", "-h"] {
        let output = bin().arg(option).output().unwrap();
        assert_eq!(output.status.code(), Some(0), "{option}");
        let out = stdout(&output);
        for needle in [
            "использование",
            "nginr [--] <конфиг>",
            "--test",
            "-t",
            "--print-default-config",
            "--version",
            "-V",
            "конец опций",
        ] {
            assert!(out.contains(needle), "{option}: нет {needle:?} в {out}");
        }
        assert!(output.stderr.is_empty(), "{option}: {}", stderr(&output));
    }
}

#[test]
fn version_aliases_print_one_package_version_line() {
    let prefix = format!("nginr {}", env!("CARGO_PKG_VERSION"));
    for option in ["--version", "-V"] {
        let output = bin()
            .env_remove("NGINR_BUILD_COMMIT")
            .arg(option)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(0), "{option}");
        let out = stdout(&output);
        assert_eq!(out.lines().count(), 1, "{option}: {out:?}");
        assert!(out.ends_with('\n'), "{option}: {out:?}");
        let rest = out
            .strip_prefix(prefix.as_str())
            .unwrap_or_else(|| panic!("{option}: {out:?}"));
        let rest = rest.trim_end_matches(['\r', '\n']);
        assert!(
            rest.is_empty() || (rest.starts_with(" (commit ") && rest.ends_with(')')),
            "{option}: {out:?}"
        );
        assert!(output.stderr.is_empty(), "{option}: {}", stderr(&output));
    }
}

#[test]
fn unknown_options_are_usage_errors_exit_2() {
    for option in ["--no-such-option", "-x"] {
        let output = bin().arg(option).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{option}");
        let err = stderr(&output);
        assert!(err.contains("неизвестная опция"), "{option}: {err}");
        assert!(err.contains("использование"), "{option}: {err}");
        assert!(stdout(&output).is_empty(), "{option}");
    }
}

#[test]
fn too_many_config_arguments_exit_2() {
    let output = bin().args(["one.conf", "two.conf"]).output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    let err = stderr(&output);
    assert!(err.contains("лишний аргумент"), "{err}");
    assert!(err.contains("использование"), "{err}");
    assert!(stdout(&output).is_empty());
}

#[test]
fn test_option_without_config_exits_2() {
    for option in ["--test", "-t"] {
        let output = bin().arg(option).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{option}");
        let err = stderr(&output);
        assert!(err.contains("требует путь"), "{option}: {err}");
        assert!(err.contains("использование"), "{option}: {err}");
        assert!(stdout(&output).is_empty(), "{option}");
    }
}

#[test]
fn test_mode_reports_invalid_config_on_stderr() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_config(dir.path(), "invalid.conf", "listen = \"127.0.0.1:9\"\n");
    let output = bin().arg("--test").arg(&path).output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    let out = stdout(&output);
    assert!(out.is_empty(), "{out}");
    let err = stderr(&output);
    assert!(err.contains("конфиг не разобран"), "{err}");
    assert!(err.contains(&path.display().to_string()), "{err}");
}

#[test]
fn test_mode_accepts_valid_config_without_binding_occupied_port() {
    let occupied = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = occupied.local_addr().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let text = format!(
        "events {{\n    worker_connections 64;\n}}\n\
         http {{\n    server {{\n        listen {addr};\n        root public;\n\
             index index.html;\n        location / {{\n\
                 try_files $uri $uri/ =404;\n        }}\n    }}\n}}\n"
    );
    let path = write_config(dir.path(), "nginr.conf", &text);

    for option in ["--test", "-t"] {
        let output = bin()
            .env("RUST_LOG", "debug")
            .arg(option)
            .arg(&path)
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(0),
            "{option}: {}",
            stderr(&output)
        );
        let out = stdout(&output);
        assert!(out.contains("проверена успешно"), "{option}: {out}");
        assert!(out.contains(&path.display().to_string()), "{option}: {out}");
        assert!(output.stderr.is_empty(), "{option}: {}", stderr(&output));
    }
    drop(occupied);
}

#[test]
fn print_default_config_is_commented_valid_and_creates_no_files() {
    let empty_dir = tempfile::tempdir().unwrap();
    let output = bin()
        .current_dir(empty_dir.path())
        .arg("--print-default-config")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "{}", stderr(&output));
    assert!(
        fs::read_dir(empty_dir.path()).unwrap().next().is_none(),
        "--print-default-config не должен создавать файлы"
    );

    let out = stdout(&output);
    assert!(out.starts_with('#'), "{out}");
    for needle in [
        "events {",
        "http {",
        "listen 127.0.0.1:8080;",
        "try_files $uri $uri/ =404;",
    ] {
        assert!(out.contains(needle), "нет {needle:?} в {out}");
    }

    let config_dir = tempfile::tempdir().unwrap();
    let path = config_dir.path().join("nginr.conf");
    fs::write(&path, &output.stdout).unwrap();
    let checked = bin().arg("--test").arg(&path).output().unwrap();
    assert_eq!(checked.status.code(), Some(0), "{}", stderr(&checked));
    let files: Vec<OsString> = fs::read_dir(config_dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(files, vec![OsString::from("nginr.conf")]);
}

#[test]
fn double_dash_treats_dash_prefixed_argument_as_config_path() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("--help"), "listen = \"127.0.0.1:9\"\n").unwrap();
    let output = bin()
        .current_dir(dir.path())
        .args(["--", "--help"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).is_empty());
    let err = stderr(&output);
    assert!(err.contains("конфиг не разобран"), "{err}");
    assert!(!err.contains("использование"), "{err}");
}
