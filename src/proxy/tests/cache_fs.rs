// Тесты безопасного probe свободного места (F1).

use super::cache_fs::available_space;

#[test]
fn cache_fs_available_space_tempdir_reports_free_bytes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let free = available_space(dir.path()).expect("probe должен поддерживать каталог cache");
    assert!(
        free > 0,
        "ожидались доступные байты на ФС tempdir, получено {free}"
    );
}

#[test]
fn cache_fs_available_space_missing_path_is_err() {
    let dir = tempfile::tempdir().expect("tempdir");
    let missing = dir.path().join("missing-cache-dir");
    let result = available_space(&missing);
    assert!(
        result.is_err(),
        "несуществующий путь должен давать Err probe, получено {result:?}"
    );
}

#[test]
fn cache_fs_available_space_existing_file_is_ok() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("existing-file");
    std::fs::write(&file, b"x").expect("создание файла для probe");
    let free = available_space(&file).expect("probe должен поддерживать существующий файл");
    assert!(
        free > 0,
        "ожидались доступные байты для файла, получено {free}"
    );
}
