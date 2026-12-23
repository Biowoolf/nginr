//! Именованное событие Windows для `nginr -s reload`.

use std::path::Path;

use winsafe::guard::CloseHandleGuard;
use winsafe::{co, HEVENT};

pub fn event_name(path: &Path) -> Result<String, String> {
    let canonical = path
        .canonicalize()
        .map_err(|err| format!("{}: {err}", path.display()))?;
    let digest = ring::digest::digest(
        &ring::digest::SHA256,
        canonical.as_os_str().as_encoded_bytes(),
    );
    let mut hex = String::with_capacity(digest.as_ref().len() * 2);
    for byte in digest.as_ref() {
        hex.push_str(&format!("{byte:02x}"));
    }
    Ok(format!("Local\\nginr_reload_{hex}"))
}

pub fn create(name: &str) -> Result<CloseHandleGuard<HEVENT>, String> {
    HEVENT::CreateEvent(None, false, false, Some(name)).map_err(|err| err.to_string())
}

pub fn signal(name: &str) -> Result<(), String> {
    // OpenEvent в winsafe — метод экземпляра и не использует self.
    // Неименованное событие нужно только чтобы вызвать OpenEvent:
    // CreateEvent на отсутствующем имени создал бы новое событие и
    // команда ошибочно завершилась бы успехом.
    let anchor = HEVENT::CreateEvent(None, false, false, None).map_err(|err| err.to_string())?;
    let opened = anchor
        .OpenEvent(co::EVENT_RIGHTS::MODIFY_STATE, false, name)
        .map_err(|err| err.to_string())?;
    opened.SetEvent().map_err(|err| err.to_string())
}

pub fn wait(event: &CloseHandleGuard<HEVENT>) -> Result<(), String> {
    match event.WaitForSingleObject(None) {
        Ok(co::WAIT::OBJECT_0) => Ok(()),
        Ok(other) => Err(format!("{other:?}")),
        Err(err) => Err(err.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_file_spellings_share_the_event_name() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nginx.conf");
        std::fs::write(&path, "events {}\n").unwrap();
        let direct = event_name(&path).unwrap();
        let dotted = event_name(&dir.path().join(".").join("nginx.conf")).unwrap();
        assert_eq!(direct, dotted);
        assert!(direct.starts_with("Local\\nginr_reload_"), "{direct}");
        assert_eq!(direct.len(), "Local\\nginr_reload_".len() + 64);
    }

    #[test]
    fn missing_event_is_not_created_by_signal() {
        let name = format!("Local\\nginr_reload_missing_{}", std::process::id());
        assert!(signal(&name).is_err());
        assert!(signal(&name).is_err());
    }

    #[test]
    fn signal_wakes_the_waiter() {
        let name = format!("Local\\nginr_reload_wake_{}", std::process::id());
        let event = create(&name).unwrap();
        signal(&name).unwrap();
        wait(&event).unwrap();
    }
}
