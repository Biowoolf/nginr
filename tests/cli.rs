use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_nginr"))
}

#[test]
fn usage_without_args_exits_1() {
    let output = bin().output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(err.contains("использование"), "{err}");
}

#[test]
fn missing_file_exits_1() {
    let output = bin().arg("нет-такого-файла.toml").output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(err.contains("не удалось прочитать"), "{err}");
}

#[test]
fn config_without_limits_exits_1() {
    let path = std::env::temp_dir().join(format!("nginr-cli-{}.toml", std::process::id()));
    std::fs::write(&path, "listen = \"127.0.0.1:9\"\n").unwrap();
    let output = bin().arg(&path).output().unwrap();
    let _ = std::fs::remove_file(&path);
    assert_eq!(output.status.code(), Some(1));
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(err.contains("конфиг не разобран"), "{err}");
}
